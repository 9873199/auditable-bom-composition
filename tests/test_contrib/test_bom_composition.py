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

from json import loads
from unittest import TestCase

from lxml import etree
from packageurl import PackageURL

from cyclonedx.contrib.bom import (
    BomComposer,
    BomCompositionConflictException,
    BomCompositionDanglingReferenceException,
    BomCompositionUnknownExtensionException,
    BomSource,
    CompositionAggregate,
    CompositionConflictKind,
    CompositionConflictStrategy,
    CompositionSpec,
    UnknownExtensionPolicy,
)
from cyclonedx.model import HashAlgorithm, HashType, Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.service import Service
from cyclonedx.model.vulnerability import BomTarget, Vulnerability
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion
from cyclonedx.schema.schema import SCHEMA_VERSIONS
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.validation.xml import XmlValidator


def _component(
    name: str = 'lib', bom_ref: str = 'component-1', *,
    version: str = '1.0.0',
    purl: str = 'pkg:npm/org/lib@1.0.0',
    hash_content: str = 'a' * 64,
    properties: tuple[Property, ...] = (),
    nested: tuple[Component, ...] = (),
) -> Component:
    return Component(
        name=name, bom_ref=bom_ref, version=version,
        purl=PackageURL.from_string(purl),
        hashes=[HashType(alg=HashAlgorithm.SHA_256, content=hash_content)],
        properties=list(properties), components=list(nested))


def _supplier_bom(
    hash_content: str = 'a' * 64, vuln_id: str = 'CVE-2024-0001',
    *, cyclic: bool = False,
) -> Bom:
    nested = Component(
        name='plugin', bom_ref='nested-1', version='1.2',
        purl=PackageURL.from_string('pkg:npm/org/plugin@1.2'))
    root = _component(hash_content=hash_content, nested=(nested,))
    service = Service(name='api', bom_ref='service-1', version='2.0')
    vulnerability = Vulnerability(
        id=vuln_id, bom_ref='vuln-1', affects=[BomTarget(ref='component-1')])
    dependencies = [Dependency(root.bom_ref, [Dependency(service.bom_ref)])]
    if cyclic:
        # cyclic dependency graph must not cause infinite recursion
        dependencies.append(Dependency(service.bom_ref, [Dependency(root.bom_ref)]))
    return Bom(
        components=[root], services=[service], vulnerabilities=[vulnerability],
        dependencies=dependencies)


class TestNamespaceIsolation(TestCase):

    def test_colliding_bom_refs_get_independent_namespaces(self) -> None:
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('vendor-a'), _supplier_bom('a' * 64, 'CVE-1')),
                (BomSource('vendor-b'), _supplier_bom('b' * 64, 'CVE-2')),
            ])
        refs = {c.bom_ref.value for c in result.bom._get_all_components()}
        self.assertIn('vendor-a/component-1', refs)
        self.assertIn('vendor-b/component-1', refs)
        self.assertIn('vendor-a/nested-1', refs)
        # vulnerability from A must not point at B's component
        targets = {
            (v.id, t.ref)
            for v in result.bom.vulnerabilities for t in v.affects
        }
        self.assertIn(('CVE-1', 'vendor-a/component-1'), targets)
        self.assertIn(('CVE-2', 'vendor-b/component-1'), targets)
        self.assertNotIn(('CVE-1', 'vendor-b/component-1'), targets)

    def test_input_boms_are_not_mutated(self) -> None:
        bom = _supplier_bom()
        original_refs = [c.bom_ref.value for c in bom._get_all_components()]
        BomComposer().compose([(BomSource('vendor-a'), bom)])
        self.assertEqual(
            original_refs, [c.bom_ref.value for c in bom._get_all_components()])
        self.assertEqual('component-1', next(iter(bom.dependencies)).ref.value)

    def test_duplicate_namespace_is_rejected(self) -> None:
        bom = _supplier_bom()
        with self.assertRaises(ValueError):
            BomComposer().compose([
                (BomSource('same'), bom), (BomSource('same'), bom)])


class TestComponentIdentity(TestCase):

    def test_identical_components_merge_into_one_with_unioned_fields(self) -> None:
        first = Bom(components=[_component(properties=(Property(name='p', value='1'),))])
        second = Bom(components=[_component(properties=(Property(name='p', value='2'),))])
        result = BomComposer().compose([
            (BomSource('a'), first), (BomSource('b'), second)])
        self.assertEqual(1, len(result.bom.components))
        merged = next(iter(result.bom.components))
        self.assertEqual({'1', '2'}, {p.value for p in merged.properties})
        self.assertEqual(2, len(
            result.audit.sources_for_component(merged.bom_ref.value)))

    def test_same_purl_conflicting_hash_keeps_separate_and_reports(self) -> None:
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('a'), Bom(components=[_component(hash_content='a' * 64)])),
                (BomSource('b'), Bom(components=[_component(hash_content='b' * 64)])),
            ])
        self.assertEqual(2, len(result.bom.components))
        self.assertIn(
            CompositionConflictKind.HASH_CONFLICT,
            {c.kind for c in result.audit.conflicts})

    def test_conflict_fail_strategy_publishes_nothing(self) -> None:
        with self.assertRaises(BomCompositionConflictException):
            BomComposer(conflict_strategy=CompositionConflictStrategy.FAIL).compose([
                (BomSource('a'), Bom(components=[_component(hash_content='a' * 64)])),
                (BomSource('b'), Bom(components=[_component(hash_content='b' * 64)])),
            ])

    def test_missing_version_is_not_a_wildcard(self) -> None:
        with_version = Bom(components=[_component()])
        without_version = Bom(components=[_component(version='', purl='pkg:npm/org/lib@1.0.0')])
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('a'), with_version), (BomSource('b'), without_version)])
        self.assertEqual(2, len(result.bom.components))
        self.assertIn(
            CompositionConflictKind.MISSING_VERSION,
            {c.kind for c in result.audit.conflicts})

    def test_platform_qualifier_conflict_keeps_independent_objects(self) -> None:
        linux = Bom(components=[_component(purl='pkg:npm/org/lib@1.0.0?os=linux')])
        windows = Bom(components=[_component(purl='pkg:npm/org/lib@1.0.0?os=windows')])
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('a'), linux), (BomSource('b'), windows)])
        self.assertEqual(2, len(result.bom.components))
        self.assertIn(
            CompositionConflictKind.PLATFORM_QUALIFIER_CONFLICT,
            {c.kind for c in result.audit.conflicts})

    def test_components_without_purl_are_never_merged(self) -> None:
        anonymous = Component(name='thing', bom_ref='component-1')
        result = BomComposer().compose([
            (BomSource('a'), Bom(components=[anonymous])),
            (BomSource('b'), Bom(components=[Component(name='thing', bom_ref='component-1')])),
        ])
        self.assertEqual(2, len(result.bom.components))
        self.assertEqual([], result.audit.conflicts)

    def test_nested_assembly_is_preserved_not_flattened(self) -> None:
        result = BomComposer().compose([
            (BomSource('a'), _supplier_bom())])
        root = next(iter(result.bom.components))
        self.assertEqual(['a/nested-1'], [c.bom_ref.value for c in root.components])
        self.assertEqual(1, len(result.bom.components))


class TestReferenceIntegrity(TestCase):

    def test_dependency_edges_are_remapped_and_traced(self) -> None:
        result = BomComposer().compose([
            (BomSource('vendor-a'), _supplier_bom())])
        edges = {
            (d.ref.value, child.ref.value)
            for d in result.bom.dependencies for child in d.dependencies
        }
        self.assertIn(('vendor-a/component-1', 'vendor-a/service-1'), edges)
        sources = result.audit.sources_for_dependency(
            'vendor-a/component-1', 'vendor-a/service-1')
        self.assertEqual(('vendor-a',), tuple(s.namespace for s in sources))
        result.bom.validate()

    def test_cyclic_dependency_graph_terminates_and_validates(self) -> None:
        result = BomComposer().compose([
            (BomSource('a'), _supplier_bom(cyclic=True))])
        edges = {
            (d.ref.value, child.ref.value)
            for d in result.bom.dependencies for child in d.dependencies
        }
        self.assertIn(('a/component-1', 'a/service-1'), edges)
        self.assertIn(('a/service-1', 'a/component-1'), edges)
        result.bom.validate()

    def test_dangling_vulnerability_target_fails_the_whole_composition(self) -> None:
        bom = Bom(vulnerabilities=[
            Vulnerability(id='CVE-x', bom_ref='v', affects=[BomTarget(ref='ghost')])])
        with self.assertRaises(BomCompositionDanglingReferenceException):
            BomComposer().compose([(BomSource('a'), bom)])

    def test_dangling_dependency_fails(self) -> None:
        component = _component()
        bom = Bom(components=[component], dependencies=[
            Dependency(component.bom_ref, [Dependency(BomRef('ghost'))])])
        with self.assertRaises(BomCompositionDanglingReferenceException):
            BomComposer().compose([(BomSource('a'), bom)])

    def test_composition_declarations_are_validated_and_remapped(self) -> None:
        bom = _supplier_bom()
        spec = CompositionSpec(
            aggregate=CompositionAggregate.COMPLETE,
            ref='component-1', assembled_from=('nested-1',))
        result = BomComposer().compose_with_compositions(
            [(BomSource('a'), bom)], [(BomSource('a'), spec)])
        self.assertIn(
            'complete:a/component-1|a/nested-1',
            result.audit.composition_provenance)

    def test_composition_with_unknown_ref_fails(self) -> None:
        spec = CompositionSpec(
            aggregate=CompositionAggregate.COMPLETE,
            ref='component-1', assembled_from=('ghost',))
        with self.assertRaises(BomCompositionDanglingReferenceException):
            BomComposer().compose_with_compositions(
                [(BomSource('a'), _supplier_bom())],
                [(BomSource('a'), spec)])


class TestDeterminismAndProvenance(TestCase):

    def test_same_inputs_any_order_produce_identical_output(self) -> None:
        inputs = [
            (BomSource('a'), Bom(components=[_component(hash_content='a' * 64)])),
            (BomSource('b'), Bom(components=[_component(hash_content='a' * 64)])),
        ]
        view = SCHEMA_VERSIONS[SchemaVersion.V1_7]
        first = loads(BomComposer().compose(inputs).bom.as_json(view_=view))
        second = loads(BomComposer().compose(list(reversed(inputs))).bom.as_json(view_=view))
        first.pop('serialNumber')
        second.pop('serialNumber')
        self.assertEqual(first, second)

    def test_repeated_composition_keeps_node_count_stable(self) -> None:
        bom = _supplier_bom()
        count = len(list(
            BomComposer().compose([(BomSource('a'), bom)]).bom._get_all_components()))
        again = len(list(
            BomComposer().compose([(BomSource('a'), bom)]).bom._get_all_components()))
        self.assertEqual(count, again)

    def test_reimporting_identical_material_does_not_grow_nodes(self) -> None:
        identical = Bom(components=[_component()])
        two_suppliers = BomComposer().compose([
            (BomSource('a'), identical), (BomSource('b'), identical)])
        three_suppliers = BomComposer().compose([
            (BomSource('a'), identical), (BomSource('b'), identical),
            (BomSource('c'), identical)])
        self.assertEqual(1, len(two_suppliers.bom.components))
        self.assertEqual(1, len(three_suppliers.bom.components))
        self.assertEqual(
            3, len(three_suppliers.audit.sources_for_component('a/component-1')))

    def test_affect_provenance_points_at_the_owning_source(self) -> None:
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('vendor-a'), _supplier_bom('a' * 64, 'CVE-1')),
                (BomSource('vendor-b'), _supplier_bom('b' * 64, 'CVE-2')),
            ])
        sources = result.audit.sources_for_affect(
            'vendor-a/vuln-1', 'vendor-a/component-1')
        self.assertEqual(('vendor-a',), tuple(s.namespace for s in sources))

    def test_provenance_is_attached_as_serializable_properties(self) -> None:
        result = BomComposer().compose([(BomSource('a'), _supplier_bom())])
        names = {p.name for p in result.bom.properties}
        self.assertIn('cdx:python-lib:composition:source', names)


class TestUnknownExtensions(TestCase):

    @staticmethod
    def _raw_document() -> dict:
        return {
            'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'components': [
                {'type': 'library', 'name': 'x', 'bom-ref': 'r1',
                 'vendorCustomField': {'score': 9}}],
            'vendorCustomTopLevel': [1, 2],
        }

    def test_unknown_extension_is_rejected_by_default(self) -> None:
        raw = self._raw_document()
        bom = Bom.from_json(raw)
        with self.assertRaises(BomCompositionUnknownExtensionException):
            BomComposer().compose_documents([(BomSource('a'), bom, raw)])

    def test_unknown_extension_can_be_recorded_not_silently_dropped(self) -> None:
        raw = self._raw_document()
        bom = Bom.from_json(raw)
        result = BomComposer(
            extension_policy=UnknownExtensionPolicy.RECORD).compose_documents(
                [(BomSource('a'), bom, raw)])
        joined = '\n'.join(result.audit.dropped_extensions)
        self.assertIn('vendorCustomTopLevel', joined)
        self.assertIn('vendorCustomField', joined)


class TestSerializationRoundTrip(TestCase):

    def test_composed_bom_serializes_and_reads_back_on_supported_versions(self) -> None:
        result = BomComposer(
            conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose([
                (BomSource('vendor-a'), _supplier_bom('a' * 64, 'CVE-1', cyclic=True)),
                (BomSource('vendor-b'), _supplier_bom('b' * 64, 'CVE-2')),
            ])
        for schema_version in (
            SchemaVersion.V1_4, SchemaVersion.V1_5,
            SchemaVersion.V1_6, SchemaVersion.V1_7,
        ):
            with self.subTest(schema_version=schema_version, fmt='json'):
                document = make_outputter(
                    result.bom, OutputFormat.JSON, schema_version).output_as_string()
                self.assertIsNone(
                    JsonStrictValidator(schema_version).validate_str(document))
                reread = Bom.from_json(loads(document))
                self.assertEqual(
                    4, len(list(reread._get_all_components())))  # root + nested per vendor
                self.assertEqual(2, len(reread.vulnerabilities))
            with self.subTest(schema_version=schema_version, fmt='xml'):
                document = make_outputter(
                    result.bom, OutputFormat.XML, schema_version).output_as_string()
                self.assertIsNone(
                    XmlValidator(schema_version).validate_str(document))
                reread = Bom.from_xml(etree.fromstring(document.encode('utf-8')))
                self.assertEqual(
                    4, len(list(reread._get_all_components())))  # root + nested per vendor
                self.assertEqual(2, len(reread.vulnerabilities))
