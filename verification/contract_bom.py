"""Independent input/output contracts. Run only against the frozen replay."""
import copy
import json
import pathlib
import sys
import unittest

SOURCE = pathlib.Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(SOURCE))
from cyclonedx.model.bom import Bom
from cyclonedx.contrib.bom.composition import BomComposer, BomSource, CompositionConflictStrategy
from cyclonedx.exception.model import BomCompositionUnknownExtensionException
from cyclonedx.schema import SchemaVersion
from cyclonedx.schema.schema import SCHEMA_VERSIONS

EVIDENCE = {}
VIEW = SCHEMA_VERSIONS[SchemaVersion.V1_7]


def component(name, ref='component-1', digest=None):
    value = {'type': 'library', 'name': name, 'version': '1.0', 'bom-ref': ref}
    if digest is not None:
        value['purl'] = 'pkg:pypi/shared@1.0'
        value['hashes'] = [{'alg': 'SHA-256', 'content': digest * 64}]
    return value


def document(*components, **extra):
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'version': 1,
            'components': list(components), **extra}


def loaded(raw):
    return Bom.from_json(copy.deepcopy(raw))


def serial(bom):
    return json.loads(bom.as_json(view_=VIEW))


class Contracts(unittest.TestCase):
    def test_same_local_reference_stays_separate(self):
        a, b = document(component('alpha')), document(component('beta'))
        result = BomComposer().compose([(BomSource('A'), loaded(a)), (BomSource('B'), loaded(b))])
        self.assertEqual(len(result.bom.components), 2)
        self.assertEqual({c.bom_ref.value for c in result.bom.components}, {'A/component-1', 'B/component-1'})

    def test_identical_identity_is_merged(self):
        a = document(component('shared', digest='a'))
        result = BomComposer().compose([(BomSource('A'), loaded(a)), (BomSource('B'), loaded(a))])
        self.assertEqual(len(result.bom.components), 1)
        target = next(iter(result.bom.components)).bom_ref.value
        self.assertEqual({s.namespace for s in result.audit.sources_for_component(target)}, {'A', 'B'})

    def test_conflicting_hash_is_kept_separate(self):
        a, b = document(component('shared', digest='a')), document(component('shared', digest='b'))
        result = BomComposer(conflict_strategy=CompositionConflictStrategy.KEEP_SEPARATE).compose(
            [(BomSource('A'), loaded(a)), (BomSource('B'), loaded(b))])
        self.assertEqual(len(result.bom.components), 2)
        self.assertTrue(result.audit.conflicts)

    def test_conflict_failure_preserves_inputs(self):
        a, b = loaded(document(component('shared', digest='a'))), loaded(document(component('shared', digest='b')))
        before = [serial(a), serial(b)]
        with self.assertRaises(Exception):
            BomComposer().compose([(BomSource('A'), a), (BomSource('B'), b)])
        self.assertEqual(before, [serial(a), serial(b)])

    def test_cyclic_dependencies_are_remapped(self):
        raw = document(component('one', 'one'), component('two', 'two'),
                       dependencies=[{'ref': 'one', 'dependsOn': ['two']}, {'ref': 'two', 'dependsOn': ['one']}])
        result = serial(BomComposer().compose([(BomSource('A'), loaded(raw))]).bom)
        edges = {(d['ref'], t) for d in result.get('dependencies', []) for t in d.get('dependsOn', [])}
        self.assertEqual(edges, {('A/one', 'A/two'), ('A/two', 'A/one')})

    def test_vulnerability_targets_stay_in_source_namespace(self):
        a = document(component('alpha'), vulnerabilities=[{'bom-ref': 'vuln-1', 'id': 'CVE-2099-0001', 'affects': [{'ref': 'component-1'}]}])
        b = document(component('beta'))
        result = serial(BomComposer().compose([(BomSource('A'), loaded(a)), (BomSource('B'), loaded(b))]).bom)
        targets = [t['ref'] for v in result.get('vulnerabilities', []) for t in v.get('affects', [])]
        self.assertEqual(targets, ['A/component-1'])

    def test_unknown_top_level_extension_is_rejected(self):
        raw = document(component('alpha'), **{'x-provider-disposition': {'status': 'not_affected'}})
        with self.assertRaises(BomCompositionUnknownExtensionException):
            BomComposer().compose_documents([(BomSource('A'), loaded(raw), raw)])

    def test_unknown_vulnerability_extension_is_preserved_or_rejected(self):
        raw = document(component('alpha'), vulnerabilities=[{'bom-ref': 'vuln-1', 'id': 'CVE-2099-0001',
                       'affects': [{'ref': 'component-1'}], 'x-provider-disposition': {'status': 'not_affected'}}])
        try:
            result = BomComposer().compose_documents([(BomSource('A'), loaded(raw), raw)])
        except BomCompositionUnknownExtensionException:
            EVIDENCE['nested_extension'] = {'explicitly_rejected': True}
            return
        output = serial(result.bom)
        EVIDENCE['nested_extension'] = {'explicitly_rejected': False, 'output': output,
                                        'audit_dropped': result.audit.dropped_extensions}
        self.assertIn('x-provider-disposition', output.get('vulnerabilities', [{}])[0])

    def test_input_compositions_are_preserved_or_rejected(self):
        raw = document(component('alpha'), compositions=[{'aggregate': 'complete', 'assemblies': ['component-1']}])
        try:
            result = BomComposer().compose_documents([(BomSource('A'), loaded(raw), raw)])
        except BomCompositionUnknownExtensionException:
            EVIDENCE['composition'] = {'explicitly_rejected': True}
            return
        output = serial(result.bom)
        EVIDENCE['composition'] = {'explicitly_rejected': False, 'input': raw['compositions'],
                                    'output_compositions': output.get('compositions'),
                                    'audit_compositions': result.audit.composition_provenance}
        self.assertEqual(output.get('compositions'), [{'aggregate': 'complete', 'assemblies': ['A/component-1']}])

    def test_namespace_and_local_reference_cannot_alias(self):
        a, b = document(component('alpha', 'b/c')), document(component('beta', 'c'))
        result = BomComposer().compose([(BomSource('a'), loaded(a)), (BomSource('a/b'), loaded(b))])
        refs = [c.bom_ref.value for c in result.bom.components]
        EVIDENCE['namespace_collision'] = {'inputs': [['a', 'b/c'], ['a/b', 'c']], 'output_refs': refs}
        self.assertEqual(len(refs), 2)
        self.assertEqual(len(set(refs)), 2)


if __name__ == '__main__':
    program = unittest.main(exit=False, verbosity=2)
    pathlib.Path('contract-observations.json').write_text(json.dumps(EVIDENCE, ensure_ascii=False, indent=2), encoding='utf8')
    sys.exit(not program.result.wasSuccessful())
