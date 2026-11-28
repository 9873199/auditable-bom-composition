import json,pathlib,re,subprocess,sys
d=pathlib.Path(__file__).parent
q=subprocess.run([sys.executable,'-B',str(d/'contract_bom.py'),str(d/'replay-source')],cwd=d,capture_output=True,text=True)
labels={'test_conflict_failure_preserves_inputs':'Failed merge leaves inputs intact','test_conflicting_hash_is_kept_separate':'Conflicting hashes stay separate','test_cyclic_dependencies_are_remapped':'Dependency cycle remaps correctly','test_identical_identity_is_merged':'Same identity merges with provenance','test_input_compositions_are_preserved_or_rejected':'Original composition declarations retained','test_namespace_and_local_reference_cannot_alias':'Source and local refs remain unique','test_same_local_reference_stays_separate':'Same local ref in ordinary source names','test_unknown_top_level_extension_is_rejected':'Top-level extension rejected','test_unknown_vulnerability_extension_is_preserved_or_rejected':'Vulnerability extension retained or rejected','test_vulnerability_targets_stay_in_source_namespace':'Vulnerability targets stay in source'}
rows=[]
for line in q.stderr.splitlines():
 m=re.match(r'(test_\w+) \(.*\) \.\.\. (ok|FAIL|ERROR)$',line)
 if m: rows.append((m[1],m[2]))
print('Local BOM composition checks\nSynthetic input documents; no external services.\n')
for name,state in rows:print(('PASS  ' if state=='ok' else 'FAIL  ')+labels[name])
if len(rows)!=10:print(q.stderr);raise SystemExit(2)
w=json.loads((d/'contract-observations.json').read_text())
print('\nDistinct source/ref pairs:',w['namespace_collision']['inputs'])
print('Resulting references:',w['namespace_collision']['output_refs'])
print('Nested extension explicitly rejected:',w['nested_extension']['explicitly_rejected'])
print('Nested extension drop notices:',len(w['nested_extension']['audit_dropped']))
print('Passed:',sum(s=='ok' for _,s in rows),' Failed:',sum(s!='ok' for _,s in rows))
raise SystemExit(q.returncode)
