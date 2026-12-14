# F v0.2.0 stage three — persistent registry

Development checkpoint; not a released root version. Source and state compatibility retained.
F owns CM_HOME/f_registry.db. Small transactions are serialized using BEGIN IMMEDIATE. Schema/bootstrap may create internal metadata during a read; user declarations/bindings require RW=1100. Read/validate/locate require R=1000. MainCore authenticates the signed operation and constrains its permission at checkpoints. Registry requests cannot delegate G reads. Existing same-account trust model remains.

Commands:
- cm f function list
- cm f function inspect --id utf8@1.0.0
- cm f function validate --file declaration.json
- cm f function declare --file declaration.json
- cm f function bind --format builtin-local@1.0.0 --function utf8@1.0.0 --coordinate-version unicode-codepoint/1
- cm f binding list
- cm f function unbind --format builtin-local@1.0.0 --coordinate-version unicode-codepoint/1
- cm f function remove --id custom@1.0.0
- cm f calculate --id MOUNT --format builtin-local@1.0.0 --address 0
- cm f reverse --id MOUNT --format builtin-local@1.0.0 --coordinate JSON --binding-token TOKEN

A declaration is a JSON object, e.g. {"id":"fixed-words@1.0.0","kind":"fixed","coordinate_version":"fixed-word/1","row_bytes":128,"word_bytes":2}. Supported templates UTF8, UTF16LE/BE, fixed; exact lowercase names utf8/utf16le/utf16be/fixed. L2 DSL is not implemented.
Binding is unique for (format ref, coordinate convention). Multiple conventions require --coordinate-version; absent binding returns NO_FUNCTION. Format ID is syntactically checked at declaration/binding and matched against actual mounted G1 metadata at calculation, not checked for existence at bind time. No automatic format guessing or template inference. Explicit --template preserves stage-two request-local behavior; it does not modify the persisted binding. For persisted reverse, retain the returned binding token in addition to the five coordinates. It is a hash of format, convention, generation and immutable function spec, not an authentication token. Rebind changes generation even if function unchanged. The coordinate V remains the G source revision, not a binding revision. The result is rechecked against current binding before return; not an atomic guarantee against changes after the final check. Bound fixed requests have a read-only parent scope, but MainCore does not independently resolve the F binding; F decides whether to request bytes or metadata. No untrusted same-account security boundary.
Retired versions retain tombstones and cannot be reused; quota 256 versions including builtins and retired, 512 bindings. Builtin functions cannot retire. Unbind before removing a referenced function. SQLite transactional rollback on denied final checkpoint; no guarantee against revocation after the checkpoint and before commit.

Backup: DDM/baseline-v0.2.0-f-stage3 (pre-change copies of maincore/f_delegation.py, maincore/security.py, plugins/F/__main__.py, plugins/F/Plugin.json, cm.py). New files plugins/F/persistent.py and tests/test_f_registry.py. Rollback source together; preserve database and state; never delete real keys or mounted files.
Test: python -m unittest discover -s tests -p test_f_registry.py -v. Raw evidence DDM/v0.2.0-f-stage3-tests.txt. Test uses separate temporary CM_HOME.
Remaining: safe L2 DSL, true sparse index and cache, GB text streaming, persistent pipe, batch/parallel, structured F error details across CLI, C integration, full regression. Integrated text still 1 MiB. No release bump.
