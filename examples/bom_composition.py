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

"""Compose two supplier BOMs with colliding bom-refs into one auditable BOM.

Run with:  python examples/bom_composition.py
"""

from packageurl import PackageURL

from cyclonedx.contrib.bom import BomComposer, BomSource, CompositionConflictStrategy
from cyclonedx.model import HashAlgorithm, HashType
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.vulnerability import BomTarget, Vulnerability


def _supplier_bom(hash_content: str, cve_id: str) -> Bom:
    component = Component(
        name='logging-lib', bom_ref='component-1', version='4.2.0',
        purl=PackageURL.from_string('pkg:npm/acme/logging-lib@4.2.0'),
        hashes=[HashType(alg=HashAlgorithm.SHA_256, content=hash_content)])
    vulnerability = Vulnerability(
        id=cve_id, bom_ref='vuln-1', affects=[BomTarget(ref='component-1')])
    return Bom(components=[component], vulnerabilities=[vulnerability])


def main() -> None:
    # Both suppliers happen to use the bom-ref "component-1".
    supplier_a = _supplier_bom('a' * 64, 'CVE-2024-0001')
    supplier_b = _supplier_bom('b' * 64, 'CVE-2024-0002')

    composer = BomComposer(
        conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE)
    result = composer.compose([
        (BomSource(namespace='supplier-a'), supplier_a),
        (BomSource(namespace='supplier-b'), supplier_b),
    ])

    for component in result.bom.components:
        print('component:', component.bom_ref.value)
    for conflict in result.audit.conflicts:
        print('conflict:', conflict.kind.value, '-', conflict.message)
    for vulnerability in result.bom.vulnerabilities:
        for target in vulnerability.affects:
            assert vulnerability.bom_ref.value is not None
            sources = result.audit.sources_for_affect(
                vulnerability.bom_ref.value, target.ref)
            print(vulnerability.id, 'affects', target.ref,
                  'declared by', [s.namespace for s in sources])


if __name__ == '__main__':
    main()
