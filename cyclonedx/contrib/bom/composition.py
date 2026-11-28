# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""
Auditable composition (merge) of multiple CycloneDX BOMs.

Each input BOM is first placed into its own *source namespace*. Every ``bom-ref``
of every object inside that BOM is then rewritten to a stable, namespaced value,
so references such as ``component-1`` coming from different suppliers can never
collide. Components are only merged into one object when they provably describe
the same identity; contradictory data (same PURL, different hash, missing
version or different platform qualifiers) keeps the objects separate and is
reported as a conflict.

The result of a composition is a :class:`BomCompositionResult` which gives
access to the merged :class:`~cyclonedx.model.bom.Bom` and to a
:class:`CompositionAudit` that explains, for every component, dependency edge,
composition and vulnerability affect, which source BOM the data came from.

The composition never mutates the input BOMs and never publishes a partial
result: any failure raises before a result is returned.
"""

__all__ = [
    'BomSource',
    'CompositionSpec',
    'CompositionAggregate',
    'CompositionConflict',
    'CompositionConflictKind',
    'CompositionConflictStrategy',
    'ComponentFieldConflict',
    'BomComposer',
    'BomCompositionResult',
    'CompositionAudit',
    'ProvenanceRecord',
    'UnknownExtensionPolicy',
]

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from itertools import chain
from json import dumps as json_dumps, loads as json_loads
from typing import TYPE_CHECKING, Any, Optional

from ...exception.model import (
    BomCompositionConflictException,
    BomCompositionDanglingReferenceException,
    BomCompositionUnknownExtensionException,
)
from ...model import Property
from ...model.bom_ref import BomRef
from ...model.component import Component
from ...model.dependency import Dependency
from ...model.service import Service
from ...model.vulnerability import Vulnerability
from ...schema import SchemaVersion
from ...schema.schema import SCHEMA_VERSIONS

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterable, Sequence

    from ...model.bom import Bom

# The view used for the deep-copy round trip. It is the newest version this
# library supports, so the copy preserves the largest possible set of fields.
_COPY_VIEW = SCHEMA_VERSIONS[SchemaVersion.V1_7]

# Property names used to attach machine-readable provenance to the result BOM.
_PROP_NS = 'cdx:python-lib:composition'
_PROP_SOURCE = f'{_PROP_NS}:source'
_PROP_COMPOSITION = f'{_PROP_NS}:composition'

# Top-level JSON keys the library knows about. Anything else is an extension
# that cannot be represented by the model and would be silently dropped.
_KNOWN_BOM_JSON_KEYS = frozenset({
    '$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version',
    'metadata', 'components', 'services', 'externalReferences', 'dependencies',
    'compositions', 'vulnerabilities', 'properties', 'definitions',
    'annotations', 'formulation', 'signature',
})
# Modeled containers whose unknown children are likewise unrepresentable.
_KNOWN_COMPONENT_JSON_KEYS = frozenset({
    'type', 'mime-type', 'bom-ref', 'supplier', 'manufacturer', 'authors',
    'author', 'publisher', 'group', 'name', 'version', 'description', 'scope',
    'hashes', 'licenses', 'copyright', 'cpe', 'purl', 'swid', 'modified',
    'pedigree', 'externalReferences', 'properties', 'components', 'evidence',
    'releaseNotes', 'omniborId', 'swhid', 'cryptoProperties', 'tags',
    'isExternal',
})
_KNOWN_SERVICE_JSON_KEYS = frozenset({
    'bom-ref', 'provider', 'group', 'name', 'version', 'description',
    'licenses', 'externalReferences', 'endpoints', 'authenticated',
    'crossTrustBoundary', 'data', 'trustZone', 'properties', 'services',
})


class CompositionConflictStrategy(str, Enum):
    """
    How contradictory data for components with the same identity is handled.
    """

    #: Raise :class:`BomCompositionConflictException` on the first conflict.
    #: No partial result is published.
    FAIL = 'fail'
    #: Keep every contradictory object under its own namespaced reference and
    #: record the conflict in the audit. Nothing is overwritten.
    KEEP_SEPARATE = 'keep_separate'


class UnknownExtensionPolicy(str, Enum):
    """
    How input data that the data model cannot represent is handled.
    """

    #: Raise :class:`BomCompositionUnknownExtensionException` instead of
    #: silently dropping security-relevant extension data.
    REJECT = 'reject'
    #: Accept the input and record every dropped extension in the audit.
    RECORD = 'record'


class CompositionConflictKind(str, Enum):
    HASH_CONFLICT = 'hash_conflict'
    MISSING_VERSION = 'missing_version'
    PLATFORM_QUALIFIER_CONFLICT = 'platform_qualifier_conflict'
    FIELD_CONFLICT = 'field_conflict'


class CompositionAggregate(str, Enum):
    """
    Aggregate types of CycloneDX ``compositions``.

    See https://cyclonedx.org/docs/1.7/json/#compositions_items_aggregate
    """

    COMPLETE = 'complete'
    INCOMPLETE = 'incomplete'
    INCOMPLETE_FIRST_PARTY_ONLY = 'incomplete_first_party_only'
    INCOMPLETE_THIRD_PARTY_ONLY = 'incomplete_third_party_only'
    UNKNOWN = 'unknown'
    NOT_SPECIFIED = 'not_specified'


@dataclass(frozen=True)
class BomSource:
    """
    Identifies one input BOM within a composition.

    The :attr:`namespace` is the prefix used for every rewritten ``bom-ref``
    and therefore must be unique within one composition.
    """

    namespace: str
    label: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.namespace or not self.namespace.strip():
            raise ValueError('BomSource.namespace must be a non-empty string')

    @property
    def display_name(self) -> str:
        return self.label or self.namespace


@dataclass(frozen=True)
class ProvenanceRecord:
    """
    One piece of data of the composed BOM traced back to a source BOM.
    """

    source: BomSource
    original_ref: Optional[str]
    composed_ref: str


@dataclass(frozen=True)
class ComponentFieldConflict:
    field_name: str
    left_value: Optional[str]
    right_value: Optional[str]


@dataclass(frozen=True)
class CompositionConflict:
    """
    A detected contradiction between components sharing an identity key.
    """

    kind: CompositionConflictKind
    identity_key: str
    sources: tuple[BomSource, ...]
    message: str
    field_conflicts: tuple[ComponentFieldConflict, ...] = ()


@dataclass(frozen=True)
class _CompositionSpec:
    """A CycloneDX ``composition`` entry supplied alongside a source BOM."""

    aggregate: CompositionAggregate
    ref: Optional[str]
    assembled_from: tuple[str, ...]


# Public alias for the otherwise internal dataclass.
CompositionSpec = _CompositionSpec


@dataclass
class CompositionAudit:
    """
    The auditable trail of a composition.

    Every mapping, merge, dependency edge, composition and vulnerability affect
    of the composed BOM can be traced back to the source BOM it came from.
    """

    sources: tuple[BomSource, ...] = ()
    #: composed component ref -> every source object merged into it
    component_provenance: dict[str, list[ProvenanceRecord]] = field(default_factory=dict)
    #: composed service ref -> source objects
    service_provenance: dict[str, list[ProvenanceRecord]] = field(default_factory=dict)
    #: composed dependency edge "ref->dependsOn" -> source objects
    dependency_provenance: dict[str, list[BomSource]] = field(default_factory=dict)
    #: composed vulnerability ref -> source objects
    vulnerability_provenance: dict[str, list[ProvenanceRecord]] = field(default_factory=dict)
    #: "vuln_ref->target_ref" -> source objects
    affect_provenance: dict[str, list[BomSource]] = field(default_factory=dict)
    #: composition entries -> source objects
    composition_provenance: dict[str, list[BomSource]] = field(default_factory=dict)
    conflicts: list[CompositionConflict] = field(default_factory=list)
    #: unrepresentable extension data that was dropped (policy RECORD)
    dropped_extensions: list[str] = field(default_factory=list)
    #: identity key -> composed ref of the canonical merged object
    identity_index: dict[str, str] = field(default_factory=dict)

    def sources_for_component(self, composed_ref: str) -> tuple[BomSource, ...]:
        return tuple(r.source for r in self.component_provenance.get(composed_ref, ()))

    def sources_for_dependency(self, ref: str, depends_on: str) -> tuple[BomSource, ...]:
        return tuple(self.dependency_provenance.get(f'{ref}->{depends_on}', ()))

    def sources_for_affect(self, vulnerability_ref: str, target_ref: str) -> tuple[BomSource, ...]:
        return tuple(self.affect_provenance.get(f'{vulnerability_ref}->{target_ref}', ()))


@dataclass
class BomCompositionResult:
    """
    The output of a successful composition.
    """

    bom: 'Bom'
    audit: CompositionAudit
    #: source namespace -> original ref value -> composed BomRef
    ref_maps: dict[str, dict[str, BomRef]]

    def provenance_properties(self) -> 'list[Property]':
        """
        Render the audit as CycloneDX properties, so the provenance survives
        serialization of the composed BOM.
        """
        props = [Property(name=_PROP_COMPOSITION,
                          value=json_dumps({'sources': [s.namespace for s in self.audit.sources]}))]
        for composed_ref, records in sorted(self.audit.component_provenance.items()):
            for record in records:
                props.append(Property(name=_PROP_SOURCE, value=json_dumps({
                    'kind': 'component',
                    'composedRef': composed_ref,
                    'source': record.source.namespace,
                    'originalRef': record.original_ref,
                })))
        for composed_ref, records in sorted(self.audit.vulnerability_provenance.items()):
            for record in records:
                props.append(Property(name=_PROP_SOURCE, value=json_dumps({
                    'kind': 'vulnerability',
                    'composedRef': composed_ref,
                    'source': record.source.namespace,
                    'originalRef': record.original_ref,
                })))
        return props


@dataclass(frozen=True)
class _Identity:
    """The strict, no-wildcard identity of a component."""

    key: str
    purl: str
    version: str
    qualifier_key: str


@dataclass
class _PlacedComponent:
    component: Component
    source: BomSource
    original_ref: Optional[str]
    composed_ref: str
    identity: Optional[_Identity]
    parent_ref: Optional[str]


def _stable_ref(namespace: str, original: str) -> str:
    return f'{namespace}/{original}'


def _require_ref(bom_ref: BomRef) -> str:
    # All refs that reach the graph stage have been namespaced, so their value
    # is guaranteed to be a non-empty string.
    value = bom_ref.value
    if value is None:  # pragma: no cover - defensive guard
        raise BomCompositionDanglingReferenceException(
            f'BomRef {bom_ref!r} has no value and cannot be remapped')
    return value


def _canonical_purl(purl: Any) -> Optional[str]:
    if purl is None:
        return None
    # PackageURL.__str__ renders qualifiers in a normalized way, but qualifier
    # ordering is not guaranteed across implementations - normalize ourselves.
    qualifiers = getattr(purl, 'qualifiers', None)
    qualifier_suffix = ''
    if qualifiers:
        ordered = '&'.join(f'{k}={v}' for k, v in sorted(qualifiers.items()))
        qualifier_suffix = f'?{ordered}'
    subpath = getattr(purl, 'subpath', None)
    subpath_suffix = f'#{subpath}' if subpath else ''
    return (f'pkg:{purl.type}/'
            f'{purl.namespace + "/" if purl.namespace else ""}'
            f'{purl.name}@{purl.version or ""}{qualifier_suffix}{subpath_suffix}')


def _component_identity(component: Component) -> Optional[_Identity]:
    # No PURL -> no cross-BOM identity claim. Such components are never merged,
    # which is the safe default for "component-1" style anonymous refs.
    purl = _canonical_purl(component.purl)
    if purl is None:
        return None
    if not component.version:
        # An empty field must never act as a wildcard match.
        return _Identity(key=f'purl:{purl}', purl=purl, version='',
                         qualifier_key=_qualifier_key(component.purl))
    qualifier_key = _qualifier_key(component.purl)
    return _Identity(
        key=f'purl:{purl}|version={component.version}|qualifiers={qualifier_key}',
        purl=purl, version=component.version, qualifier_key=qualifier_key)


def _qualifier_key(purl: Any) -> str:
    qualifiers = getattr(purl, 'qualifiers', None) or {}
    # Platform-relevant qualifiers participate in identity; every qualifier is
    # kept in the key so differing values cannot collapse into one component.
    return json_dumps(qualifiers, sort_keys=True)


# Scalar component fields compared when two components share an identity key.
# Multi-valued fields are unioned, so only contradictory scalars conflict.
_SCALAR_FIELDS = ('type', 'group', 'name', 'version', 'description', 'scope',
                  'is_external', 'copyright', 'cpe', 'publisher', 'modified')


def _scalar_value(component: Component, field_name: str) -> Optional[str]:
    value = getattr(component, field_name)
    if value is None:
        return None
    return str(value)


def _hash_index(component: Component) -> dict[str, str]:
    return {h.alg.value: h.content for h in component.hashes}


class BomComposer:
    """
    Compose multiple supplier BOMs into one auditable, namespaced BOM.

    Args:
        conflict_strategy:
            How contradictory components sharing an identity are handled.
        extension_policy:
            How data the model cannot represent is handled.
        attach_provenance_properties:
            When ``True`` (default) the composed BOM carries the audit trail as
            standard CycloneDX properties, keeping provenance serializable.

    The composer is reusable, but each :meth:`compose` call is independent:
    importing the same BOM twice through one call is idempotent, and results do
    not depend on the iteration order of the inputs.
    """

    def __init__(
        self, *,
        conflict_strategy: CompositionConflictStrategy = CompositionConflictStrategy.FAIL,
        extension_policy: UnknownExtensionPolicy = UnknownExtensionPolicy.REJECT,
        attach_provenance_properties: bool = True,
        timestamp: Optional[datetime] = None,
    ) -> None:
        self._conflict_strategy = conflict_strategy
        self._extension_policy = extension_policy
        self._attach_provenance = attach_provenance_properties
        # A fixed timestamp makes the composed BOM byte-stable across runs and
        # input permutations. Defaults to the deterministic UNIX epoch.
        self._timestamp = timestamp or datetime(1970, 1, 1, tzinfo=timezone.utc)

    def compose(self, inputs: 'Iterable[tuple[BomSource, Bom]]') -> BomCompositionResult:
        return self.compose_documents(
            [(source, bom, None) for source, bom in inputs])

    def compose_documents(
        self,
        inputs: 'Iterable[tuple[BomSource, Bom, Optional[dict[str, Any]]]]',
    ) -> BomCompositionResult:
        """
        Compose BOMs, optionally paired with the raw parsed JSON document.

        The data model ignores unknown JSON keys during deserialization.
        Supplying the raw document lets the extension policy inspect - and
        reject or record - unmodeled, potentially security-relevant extension
        data instead of losing it without notice.
        """
        ordered = sorted(inputs, key=lambda item: item[0].namespace)
        self._assert_unique_namespaces(ordered)
        audit = CompositionAudit(sources=tuple(source for source, _, _ in ordered))
        # All work happens on deep copies. The original BOMs stay untouched and
        # a failure simply drops the copies - there is no partial publication.
        copies: list[tuple[BomSource, Bom, dict[str, BomRef]]] = [
            (source, self._deep_copy(source, bom, raw_document, audit), {})
            for source, bom, raw_document in ordered
        ]
        placed: list[_PlacedComponent] = []
        for source, bom_copy, ref_map in copies:
            self._place_bom(source, bom_copy, ref_map, placed, audit)
        merged_components, component_index = self._merge_components(placed, audit)
        merged_services, service_index = self._merge_services(copies, audit)
        merged_vulns = self._merge_vulnerabilities(copies, audit)
        merged_deps = self._merge_dependencies(copies, component_index, service_index, audit)
        self._rewrite_vulnerability_targets(
            copies, component_index, service_index, audit)
        self._assert_no_dangling(merged_deps, merged_components, merged_services)

        from ...model.bom import Bom
        result_bom = Bom(
            components=merged_components,
            services=merged_services,
            dependencies=merged_deps,
            vulnerabilities=merged_vulns,
            properties=self._result_properties(
                audit, merged_components, merged_services, merged_vulns)
            if self._attach_provenance else [],
        )
        result_bom.metadata.timestamp = self._timestamp
        ref_maps = {source.namespace: ref_map for source, _, ref_map in copies}
        return BomCompositionResult(bom=result_bom, audit=audit, ref_maps=ref_maps)

    def compose_with_compositions(
        self,
        inputs: 'Iterable[tuple[BomSource, Bom]]',
        compositions: 'Iterable[tuple[BomSource, _CompositionSpec]]',
    ) -> BomCompositionResult:
        """
        Compose BOMs together with explicit CycloneDX composition declarations.

        The core model of this library version does not deserialize the
        ``compositions`` container yet. Callers that parsed such data themselves
        can hand it in here; every reference is validated and remapped, and each
        declaration is preserved in the audit instead of being silently lost.
        """
        ordered_compositions = sorted(compositions, key=lambda item: item[0].namespace)
        result = self.compose(inputs)
        namespaces = {source.namespace: source for source in result.audit.sources}
        for source, spec in ordered_compositions:
            if source.namespace not in namespaces:
                raise ValueError(
                    f'composition source {source.namespace!r} is not part of the composition')
            ref_map = result.ref_maps[source.namespace]
            remapped_refs = [
                self._map_spec_ref(source, ref_map, ref)
                for ref in chain((spec.ref,), spec.assembled_from) if ref
            ]
            key = f'{spec.aggregate.value}:{"|".join(sorted(remapped_refs))}'
            result.audit.composition_provenance.setdefault(key, [])
            if source not in result.audit.composition_provenance[key]:
                result.audit.composition_provenance[key].append(source)
            self._assert_spec_refs_known(key, remapped_refs, result)
        return result

    @staticmethod
    def _map_spec_ref(source: BomSource, ref_map: dict[str, BomRef], ref: str) -> str:
        mapped = ref_map.get(ref)
        if mapped is None or mapped.value is None:
            raise BomCompositionDanglingReferenceException(
                f'composition reference {ref!r} from {source.namespace} '
                'does not match any bom-ref of that BOM')
        return mapped.value

    @staticmethod
    def _assert_spec_refs_known(
        key: str, refs: list[str], result: BomCompositionResult,
    ) -> None:
        known_components = {_require_ref(c.bom_ref) for c in result.bom.components}
        known_services = {_require_ref(s.bom_ref) for s in result.bom.services}
        nested = {_require_ref(c.bom_ref) for c in result.bom._get_all_components()}
        known = known_components | known_services | nested
        for ref in refs:
            if ref not in known:
                raise BomCompositionDanglingReferenceException(
                    f'composition entry {key!r} references unknown object {ref!r}')

    @staticmethod
    def _assert_unique_namespaces(
        ordered: 'Sequence[tuple[BomSource, Bom, Optional[dict[str, Any]]]]',
    ) -> None:
        seen: set[str] = set()
        for source, _, _ in ordered:
            if source.namespace in seen:
                raise ValueError(f'duplicate source namespace: {source.namespace!r}')
            seen.add(source.namespace)

    def _deep_copy(
        self, source: BomSource, bom: 'Bom',
        raw_document: Optional[dict[str, Any]], audit: CompositionAudit,
    ) -> 'Bom':
        # The caller-supplied raw document still contains unknown keys. When it
        # is not available, fall back to the model's own serialization, which
        # only carries modeled data and therefore cannot hide extensions.
        scan_target = raw_document if raw_document is not None else json_loads(
            bom.as_json(view_=_COPY_VIEW))  # type: ignore[attr-defined]
        self._check_extensions(source, scan_target, audit)
        raw = json_loads(bom.as_json(view_=_COPY_VIEW))  # type: ignore[attr-defined]
        from ...model.bom import Bom
        copy: Bom = Bom.from_json(raw)  # type: ignore[attr-defined]
        return copy

    def _check_extensions(
        self, source: BomSource, raw: dict[str, Any], audit: CompositionAudit,
    ) -> None:
        unknown_top = sorted(set(raw) - _KNOWN_BOM_JSON_KEYS)
        unknown_component = self._unknown_container_keys(
            raw.get('components', ()), _KNOWN_COMPONENT_JSON_KEYS, source, 'component')
        unknown_service = self._unknown_container_keys(
            raw.get('services', ()), _KNOWN_SERVICE_JSON_KEYS, source, 'service')
        findings = [f'{source.namespace}:${key}' for key in unknown_top]
        findings.extend(unknown_component)
        findings.extend(unknown_service)
        if not findings:
            return
        if self._extension_policy is UnknownExtensionPolicy.REJECT:
            raise BomCompositionUnknownExtensionException(
                'input contains unmodeled extension data that cannot be preserved: '
                + ', '.join(findings))
        audit.dropped_extensions.extend(findings)

    @staticmethod
    def _unknown_container_keys(
        containers: Any, known: frozenset[str], source: BomSource, kind: str,
    ) -> list[str]:
        findings: list[str] = []

        def walk(items: Any) -> None:
            for item in items or ():
                if not isinstance(item, dict):
                    continue
                for key in sorted(set(item) - known):
                    findings.append(f'{source.namespace}:{kind}[{item.get("bom-ref", "?")}].{key}')
                walk(item.get('components', ()))
                walk(item.get('services', ()))

        walk(containers)
        return findings

    def _place_bom(
        self, source: BomSource, bom: 'Bom', ref_map: dict[str, BomRef],
        placed: list[_PlacedComponent], audit: CompositionAudit,
    ) -> None:
        # Every reference object of this BOM gets a stable namespaced value.
        all_components = list(bom._get_all_components())
        for component in all_components:
            self._remap_bom_ref(source, component.bom_ref, ref_map)
        for service in bom.services:
            self._remap_bom_ref(source, service.bom_ref, ref_map)
        for vulnerability in bom.vulnerabilities:
            self._remap_bom_ref(source, vulnerability.bom_ref, ref_map)
        self._remap_graph_refs(source, bom, ref_map)

        # Record placement with explicit parent linkage for nested assemblies.
        roots: list[Component] = []
        if bom.metadata.component is not None:
            roots.append(bom.metadata.component)
        roots.extend(bom.components)
        for root in roots:
            self._place_tree(root, source, None, placed, audit)
        for service in bom.services:
            service_ref = _require_ref(service.bom_ref)
            audit.service_provenance.setdefault(service_ref, []).append(
                ProvenanceRecord(source=source, original_ref=None, composed_ref=service_ref))

    @staticmethod
    def _remap_graph_refs(
        source: BomSource, bom: 'Bom', ref_map: dict[str, BomRef],
    ) -> None:
        # Dependency BomRefs are separate instances from the component/service
        # BomRefs after deserialization, so they are rewritten by value through
        # the same namespace map. The same applies to vulnerability targets.
        for dependency in bom.dependencies:
            BomComposer._remap_value_bom_ref(source, dependency.ref, ref_map)
            for child in dependency.dependencies:
                BomComposer._remap_value_bom_ref(source, child.ref, ref_map)
        for vulnerability in bom.vulnerabilities:
            for target in vulnerability.affects:
                mapped = ref_map.get(target.ref)
                if mapped is not None and mapped.value is not None:
                    target.ref = mapped.value
                # Unknown targets stay untouched here and fail the dangling
                # reference checks below, instead of being rewritten blindly.

    def _place_tree(
        self, component: Component, source: BomSource, parent_ref: Optional[str],
        placed: list[_PlacedComponent], audit: CompositionAudit,
    ) -> None:
        # Iterative, identity-based traversal: cyclic assembly graphs terminate.
        stack: list[tuple[Component, Optional[str]]] = [(component, parent_ref)]
        seen_ids: set[int] = set()
        while stack:
            current, current_parent = stack.pop()
            if id(current) in seen_ids:
                continue
            seen_ids.add(id(current))
            composed_ref = _require_ref(current.bom_ref)
            record = _PlacedComponent(
                component=current, source=source,
                original_ref=self._original_value(source, composed_ref),
                composed_ref=composed_ref,
                identity=_component_identity(current),
                parent_ref=current_parent)
            placed.append(record)
            audit.component_provenance.setdefault(composed_ref, []).append(
                ProvenanceRecord(source=source, original_ref=record.original_ref,
                                 composed_ref=composed_ref))
            for child in current.components:
                stack.append((child, composed_ref))

    @staticmethod
    def _original_value(source: BomSource, composed_ref: str) -> Optional[str]:
        prefix = f'{source.namespace}/'
        return composed_ref[len(prefix):] if composed_ref.startswith(prefix) else composed_ref

    @staticmethod
    def _remap_bom_ref(
        source: BomSource, bom_ref: BomRef, ref_map: dict[str, BomRef],
    ) -> None:
        original = bom_ref.value
        if original is None:
            # An empty BomRef is identity-based and can never be the target of
            # a textual reference, so there is nothing to remap.
            return
        if original not in ref_map:
            ref_map[original] = BomRef(_stable_ref(source.namespace, original))
        bom_ref.value = ref_map[original].value

    @staticmethod
    def _remap_value_bom_ref(
        source: BomSource, bom_ref: BomRef, ref_map: dict[str, BomRef],
    ) -> None:
        original = bom_ref.value
        if original is None:
            return
        if original not in ref_map:
            ref_map[original] = BomRef(_stable_ref(source.namespace, original))
        bom_ref.value = ref_map[original].value

    def _merge_components(
        self, placed: list[_PlacedComponent], audit: CompositionAudit,
    ) -> tuple[list[Component], dict[str, str]]:
        # Deterministic grouping independent of input iteration order.
        groups: dict[str, list[_PlacedComponent]] = {}
        anonymous: list[_PlacedComponent] = []
        for record in sorted(placed, key=lambda r: (r.source.namespace, r.composed_ref)):
            if record.identity is None:
                anonymous.append(record)
            else:
                groups.setdefault(record.identity.key, []).append(record)
        self._detect_cross_group_conflicts(groups, audit)

        chosen: list[Component] = []
        # composed ref of every surviving component, for dangling checks
        component_index: dict[str, str] = {}
        for record in anonymous:
            chosen.append(record.component)
            component_index[record.composed_ref] = record.composed_ref

        for identity_key, members in sorted(groups.items()):
            self._detect_identity_conflicts(identity_key, members, audit)
        if self._conflict_strategy is CompositionConflictStrategy.FAIL and audit.conflicts:
            raise BomCompositionConflictException(
                f'{len(audit.conflicts)} component conflict(s) detected; see '
                'CompositionAudit.conflicts or choose KEEP_SEPARATE. First: '
                + audit.conflicts[0].message)
        for identity_key, members in sorted(groups.items()):
            conflicting = any(conflict.identity_key == identity_key for conflict in audit.conflicts)
            if conflicting:
                # Keep every object independent; nothing is overwritten.
                for record in members:
                    chosen.append(record.component)
                    component_index[record.composed_ref] = record.composed_ref
                continue
            canonical = self._unify_components(members)
            chosen.append(canonical)
            canonical_ref = _require_ref(canonical.bom_ref)
            audit.identity_index[identity_key] = canonical_ref
            merged_provenance: list[ProvenanceRecord] = []
            for record in members:
                component_index[record.composed_ref] = canonical_ref
                merged_provenance.extend(
                    audit.component_provenance.get(record.composed_ref, ()))
            audit.component_provenance[canonical_ref] = merged_provenance

        # Nested assembly linkage must point at the surviving refs and stay
        # acyclic-safe. Rebuild parents from the placement records.
        self._relink_nesting(placed, component_index)
        # Only assembly roots are top-level components; nested components stay
        # attached to their parents and are reachable via iteration.
        nested_refs = {record.composed_ref for record in placed if record.parent_ref is not None}
        roots = [component for component in self._dedupe_preserve_order(chosen)
                 if _require_ref(component.bom_ref) not in nested_refs]
        return roots, component_index

    @staticmethod
    def _detect_cross_group_conflicts(
        groups: dict[str, list[_PlacedComponent]], audit: CompositionAudit,
    ) -> None:
        # Group components by PURL core (without qualifiers) to spot platform
        # variants that deliberately ended up in different identity groups.
        by_core: dict[str, list[_PlacedComponent]] = {}
        for members in groups.values():
            for record in members:
                if record.identity is None:
                    continue
                core = record.identity.purl.split('?')[0]
                by_core.setdefault(core, []).append(record)
        for core, records in sorted(by_core.items()):
            BomComposer._check_platform_variants(core, records, audit)
            BomComposer._check_missing_versions(core, records, audit)

    @staticmethod
    def _check_platform_variants(
        core: str, records: list[_PlacedComponent], audit: CompositionAudit,
    ) -> None:
        qualifier_variants = {
            record.identity.qualifier_key for record in records
            if record.identity is not None
        }
        if len(qualifier_variants) < 2:
            return
        ordered = sorted(records, key=lambda r: (r.source.namespace, r.composed_ref))
        anchor = ordered[0]
        for record in ordered[1:]:
            if anchor.identity is None or record.identity is None:
                continue
            if anchor.identity.qualifier_key == record.identity.qualifier_key:
                continue
            audit.conflicts.append(CompositionConflict(
                kind=CompositionConflictKind.PLATFORM_QUALIFIER_CONFLICT,
                identity_key=f'purl-core:{core}',
                sources=(anchor.source, record.source),
                message='equal PURL core but different platform qualifiers; '
                        'components are kept as independent objects'))

    @staticmethod
    def _check_missing_versions(
        core: str, records: list[_PlacedComponent], audit: CompositionAudit,
    ) -> None:
        without_version = [r for r in records if r.identity is not None and not r.identity.version]
        with_version = [r for r in records if r.identity is not None and r.identity.version]
        if not without_version or not with_version:
            return
        identity_key = f'purl-core:{core}'
        if any(c.identity_key == identity_key
               and c.kind is CompositionConflictKind.MISSING_VERSION
               for c in audit.conflicts):
            return
        audit.conflicts.append(CompositionConflict(
            kind=CompositionConflictKind.MISSING_VERSION,
            identity_key=identity_key,
            sources=(without_version[0].source, with_version[0].source),
            message='a component sharing the PURL core has no version; empty '
                    'version is not treated as a wildcard'))

    def _detect_identity_conflicts(
        self, identity_key: str, members: list[_PlacedComponent],
        audit: CompositionAudit,
    ) -> None:
        if len(members) < 2:
            return
        first = members[0]
        for other in members[1:]:
            sources = (first.source, other.source)
            # 1. same PURL but contradictory hashes
            self._check_hash_conflict(identity_key, first, other, sources, audit)
            # 2. missing version on either side is never a wildcard match
            if first.identity is not None and other.identity is not None:
                if not first.identity.version or not other.identity.version:
                    audit.conflicts.append(CompositionConflict(
                        kind=CompositionConflictKind.MISSING_VERSION,
                        identity_key=identity_key, sources=sources,
                        message='a component sharing the PURL has no version; '
                                'empty version is not treated as a wildcard'))
                # 3. platform qualifiers differ (covered by key, but be explicit
                #    when PURL core is equal while qualifiers diverge)
                elif (first.identity.purl.split('?')[0] == other.identity.purl.split('?')[0]
                      and first.identity.qualifier_key != other.identity.qualifier_key):
                    audit.conflicts.append(CompositionConflict(
                        kind=CompositionConflictKind.PLATFORM_QUALIFIER_CONFLICT,
                        identity_key=identity_key, sources=sources,
                        message='equal PURL core but different platform qualifiers'))
            # 4. contradictory scalar fields
            self._check_field_conflicts(identity_key, first, other, sources, audit)

    @staticmethod
    def _check_hash_conflict(
        identity_key: str, left: _PlacedComponent, right: _PlacedComponent,
        sources: tuple[BomSource, ...], audit: CompositionAudit,
    ) -> None:
        left_hashes = _hash_index(left.component)
        right_hashes = _hash_index(right.component)
        for algorithm in sorted(set(left_hashes) & set(right_hashes)):
            if left_hashes[algorithm] != right_hashes[algorithm]:
                audit.conflicts.append(CompositionConflict(
                    kind=CompositionConflictKind.HASH_CONFLICT,
                    identity_key=identity_key, sources=sources,
                    message=(f'PURL {left.identity.purl if left.identity else "?"} '
                             f'has conflicting {algorithm} hashes')))

    @staticmethod
    def _check_field_conflicts(
        identity_key: str, left: _PlacedComponent, right: _PlacedComponent,
        sources: tuple[BomSource, ...], audit: CompositionAudit,
    ) -> None:
        field_conflicts: list[ComponentFieldConflict] = []
        for field_name in _SCALAR_FIELDS:
            left_value = _scalar_value(left.component, field_name)
            right_value = _scalar_value(right.component, field_name)
            if left_value is not None and right_value is not None and left_value != right_value:
                field_conflicts.append(ComponentFieldConflict(
                    field_name=field_name, left_value=left_value, right_value=right_value))
        if field_conflicts:
            audit.conflicts.append(CompositionConflict(
                kind=CompositionConflictKind.FIELD_CONFLICT,
                identity_key=identity_key, sources=sources,
                message='contradictory scalar fields for components with the same identity',
                field_conflicts=tuple(field_conflicts)))

    @staticmethod
    def _unify_components(members: list[_PlacedComponent]) -> Component:
        # Deterministic anchor: the object from the alphabetically first source.
        anchor = min(members, key=lambda r: (r.source.namespace, r.composed_ref)).component
        # Union multi-valued fields; equal scalars are already guaranteed by the
        # conflict checks. Nothing from a "later" BOM overwrites anything.
        hashes = list(anchor.hashes)
        properties = list(anchor.properties)
        licenses = list(anchor.licenses)
        external_refs = list(anchor.external_references)
        for record in members[1:]:
            other = record.component
            for hash_type in other.hashes:
                if hash_type not in hashes:
                    hashes.append(hash_type)
            for prop in other.properties:
                if prop not in properties:
                    properties.append(prop)
            for license_choice in other.licenses:
                if license_choice not in licenses:
                    licenses.append(license_choice)
            for ref in other.external_references:
                if ref not in external_refs:
                    external_refs.append(ref)
        anchor.hashes = hashes
        anchor.properties = properties
        anchor.licenses = licenses
        anchor.external_references = external_refs
        return anchor

    @staticmethod
    def _relink_nesting(
        placed: list[_PlacedComponent], component_index: dict[str, str],
    ) -> None:
        by_ref = {record.composed_ref: record for record in placed}
        # Reset assembly links, then re-add them through surviving refs.
        for record in placed:
            record.component.components = []
        for record in placed:
            if record.parent_ref is None:
                continue
            parent_surviving = component_index.get(record.parent_ref)
            child_surviving = component_index.get(record.composed_ref)
            if parent_surviving is None or child_surviving is None:
                continue
            parent = by_ref[record.parent_ref].component
            child = by_ref[record.composed_ref].component
            if parent is not child and child not in parent.components:
                parent.components.add(child)

    @staticmethod
    def _dedupe_preserve_order(components: list[Component]) -> list[Component]:
        unique: list[Component] = []
        seen: set[int] = set()
        for component in components:
            if id(component) not in seen:
                seen.add(id(component))
                unique.append(component)
        return unique

    @staticmethod
    def _merge_services(
        copies: list[tuple[BomSource, 'Bom', dict[str, BomRef]]],
        audit: CompositionAudit,
    ) -> tuple[list[Service], dict[str, str]]:
        services: list[Service] = []
        service_index: dict[str, str] = {}
        for source, bom, _ in sorted(copies, key=lambda item: item[0].namespace):
            for service in bom.services:
                ref = _require_ref(service.bom_ref)
                services.append(service)
                service_index[ref] = ref
                audit.service_provenance.setdefault(ref, [])  # ensure key exists
        return services, service_index

    @staticmethod
    def _merge_vulnerabilities(
        copies: list[tuple[BomSource, 'Bom', dict[str, BomRef]]],
        audit: CompositionAudit,
    ) -> list[Vulnerability]:
        # Vulnerabilities are never silently merged: even identical CVEs from
        # different suppliers stay separate, each carrying its own provenance.
        vulnerabilities: list[Vulnerability] = []
        for source, bom, _ in sorted(copies, key=lambda item: item[0].namespace):
            for vulnerability in bom.vulnerabilities:
                ref = _require_ref(vulnerability.bom_ref)
                vulnerabilities.append(vulnerability)
                audit.vulnerability_provenance.setdefault(ref, []).append(
                    ProvenanceRecord(source=source, original_ref=None, composed_ref=ref))
        return vulnerabilities

    def _merge_dependencies(
        self,
        copies: list[tuple[BomSource, 'Bom', dict[str, BomRef]]],
        component_index: dict[str, str], service_index: dict[str, str],
        audit: CompositionAudit,
    ) -> list[Dependency]:
        # Accumulate edges keyed by surviving target ref. Iteration order is
        # normalized, so equal inputs always yield an equal dependency graph.
        edges: dict[str, set[str]] = {}
        for source, bom, _ in sorted(copies, key=lambda item: item[0].namespace):
            for dependency in sorted(bom.dependencies, key=self._dependency_ref_key):
                target = _require_ref(dependency.ref)
                target_surviving = self._surviving_ref(target, component_index, service_index)
                if target_surviving is None:
                    raise BomCompositionDanglingReferenceException(
                        f'dependency target {target!r} from {source.namespace} '
                        'is not a known component or service')
                bucket = edges.setdefault(target_surviving, set())
                for child in dependency.dependencies:
                    child_ref = _require_ref(child.ref)
                    child_surviving = self._surviving_ref(
                        child_ref, component_index, service_index)
                    if child_surviving is None:
                        raise BomCompositionDanglingReferenceException(
                            f'dependency edge {target!r} -> {child_ref!r} from '
                            f'{source.namespace} points at an unknown object')
                    bucket.add(child_surviving)
                    edge_key = f'{target_surviving}->{child_surviving}'
                    audit.dependency_provenance.setdefault(edge_key, [])
                    if source not in audit.dependency_provenance[edge_key]:
                        audit.dependency_provenance[edge_key].append(source)
        # Non-recursive construction keeps cyclic graphs terminating; the model
        # stores edges, so no graph traversal is needed to build them.
        return [
            Dependency(BomRef(target), [Dependency(BomRef(dep)) for dep in sorted(deps)])
            for target, deps in sorted(edges.items())
        ]

    @staticmethod
    def _dependency_ref_key(dependency: Dependency) -> str:
        return _require_ref(dependency.ref)

    @staticmethod
    def _surviving_ref(
        ref: str, component_index: dict[str, str], service_index: dict[str, str],
    ) -> Optional[str]:
        if ref in component_index:
            return component_index[ref]
        return service_index.get(ref)

    @staticmethod
    def _rewrite_vulnerability_targets(
        copies: list[tuple[BomSource, 'Bom', dict[str, BomRef]]],
        component_index: dict[str, str], service_index: dict[str, str],
        audit: CompositionAudit,
    ) -> None:
        for source, bom, _ in sorted(copies, key=lambda item: item[0].namespace):
            for vulnerability in bom.vulnerabilities:
                vuln_ref = _require_ref(vulnerability.bom_ref)
                for target in list(vulnerability.affects):
                    original = target.ref
                    surviving = BomComposer._surviving_ref(
                        original, component_index, service_index)
                    if surviving is None:
                        raise BomCompositionDanglingReferenceException(
                            f'vulnerability {vuln_ref!r} from {source.namespace} '
                            f'affects unknown ref {original!r}')
                    target.ref = surviving
                    key = f'{vuln_ref}->{surviving}'
                    audit.affect_provenance.setdefault(key, [])
                    if source not in audit.affect_provenance[key]:
                        audit.affect_provenance[key].append(source)

    @staticmethod
    def _assert_no_dangling(
        dependencies: list[Dependency], components: list[Component],
        services: list[Service],
    ) -> None:
        known = {_require_ref(c.bom_ref) for c in
                 chain.from_iterable(c.iter_all_nested_components(include_self=True)
                                     for c in components)}
        known |= {_require_ref(s.bom_ref) for s in services}
        for dependency in dependencies:
            dep_ref = _require_ref(dependency.ref)
            if dep_ref not in known:
                raise BomCompositionDanglingReferenceException(
                    f'dangling dependency target {dep_ref!r}')
            for child in dependency.dependencies:
                child_ref = _require_ref(child.ref)
                if child_ref not in known:
                    raise BomCompositionDanglingReferenceException(
                        f'dangling dependency ref {child_ref!r}')

    def _result_properties(
        self, audit: CompositionAudit, components: list[Component],
        services: list[Service], vulnerabilities: list[Vulnerability],
    ) -> list[Property]:
        result = BomCompositionResult.__new__(BomCompositionResult)
        result.audit = audit
        result.ref_maps = {}
        properties = result.provenance_properties()
        for conflict in audit.conflicts:
            properties.append(Property(name=f'{_PROP_NS}:conflict', value=json_dumps({
                'kind': conflict.kind.value,
                'identityKey': conflict.identity_key,
                'sources': [s.namespace for s in conflict.sources],
                'message': conflict.message,
            })))
        return properties
