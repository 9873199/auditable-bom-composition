.. # Licensed under the Apache License, Version 2.0 (the "License");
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

Composing (Merging) Multiple BOMs
=================================

When several suppliers deliver CycloneDX BOMs, their ``bom-ref`` values frequently
collide (for example every supplier uses ``component-1``). Naively concatenating
the documents can therefore attach a vulnerability from supplier A to a component
owned by supplier B.

:class:`cyclonedx.contrib.bom.BomComposer` performs an auditable composition:

#. Every input BOM is placed in its own **source namespace** and every
   ``bom-ref`` (components, nested components, services, dependencies and
   vulnerability ``affects`` targets) is rewritten to a stable namespaced value.
#. Components are merged **only** when they satisfy the same strict identity.
   An empty field is never treated as a wildcard. Equal PURL but conflicting
   hashes, a missing version, or different platform qualifiers keep independent
   objects and are reported as conflicts.
#. Every remapped reference is validated, so the composed BOM cannot contain
   dangling references. Dependency graphs are handled as edge sets, so cyclic
   graphs terminate instead of recursing infinitely.
#. The result carries a :class:`~cyclonedx.contrib.bom.CompositionAudit` that
   traces every component, dependency edge, composition and vulnerability affect
   back to the source BOM. Provenance is also attached as standard CycloneDX
   properties so it survives serialization.

The composer never mutates the input BOMs and never publishes a partial result:
if a conflict strategy fails, it raises before returning. Equal inputs produce
the same canonical output regardless of traversal order.

Basic Composition
~~~~~~~~~~~~~~~~~

.. code-block:: python

    from cyclonedx.contrib.bom import BomComposer, BomSource

    result = BomComposer().compose([
        (BomSource(namespace='supplier-a'), bom_from_supplier_a),
        (BomSource(namespace='supplier-b'), bom_from_supplier_b),
    ])

    composed_bom = result.bom
    # Which suppliers contributed this component?
    result.audit.sources_for_component('supplier-a/component-1')
    # Which supplier declared this dependency edge?
    result.audit.sources_for_dependency(
        'supplier-a/component-1', 'supplier-a/service-1')
    # Which supplier declared that a vulnerability affects this target?
    result.audit.sources_for_affect(
        'supplier-a/vuln-1', 'supplier-a/component-1')

Conflict Strategies
~~~~~~~~~~~~~~~~~~~

``CompositionConflictStrategy.FAIL`` (default) raises
:class:`cyclonedx.contrib.bom.BomCompositionConflictException` on the first
contradiction. ``CompositionConflictStrategy.KEEP_SEPARATE`` keeps every
contradictory object under its own namespaced reference and records the conflict
in ``result.audit.conflicts`` instead of letting one supplier overwrite another.

Unknown Extensions
~~~~~~~~~~~~~~~~~~

The data model ignores unknown JSON keys while deserializing. Pass the raw
parsed document through ``compose_documents`` to let the extension policy
inspect it. ``UnknownExtensionPolicy.REJECT`` (default) raises
:class:`cyclonedx.contrib.bom.BomCompositionUnknownExtensionException`;
``UnknownExtensionPolicy.RECORD`` accepts the document and lists every dropped
extension in ``result.audit.dropped_extensions``. Modeled extension data such as
``properties`` is always preserved.

Composition Declarations
~~~~~~~~~~~~~~~~~~~~~~~~

This library version does not yet model the top-level CycloneDX
``compositions`` container. Use ``compose_with_compositions`` with
:class:`~cyclonedx.contrib.bom.CompositionSpec` entries: their references are
remapped and validated and the declarations are preserved in the audit rather
than silently discarded.
