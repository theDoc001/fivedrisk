# What happens when a check fails

Every cell below is tested in `fivedrisk/tests/test_fail_closed_table.py`. In every cell the wrapped call does not run.
"Block" means the surface returns a block. "Raise" means it raises an exception instead. "1 row" means exactly one audit row is written.

| Failure | `@gate` | `to_verdict` | SDK pre-tool hook | Gateway | Claude Code hook |
|---|---|---|---|---|---|
| Bad input | raise, 1 row | block, 1 row | block, 1 row | block, 1 row | block, 1 row |
| Classify error | raise, 1 row | block, 1 row | block, 1 row | block, 1 row | block, 1 row |
| Score error | raise, 1 row | block, 1 row | block, 1 row | block, 1 row | block, 1 row |
| Log busy | raise, no row | raise, no row (gap) | block, no row | raise, no row (gap) | raise, no row (gap) |
| Log unwritable | raise, no row | raise, no row (gap) | block, no row | raise, no row (gap) | raise, no row (gap) |
| Unsupported control | raise, 1 row | block, 1 row | block, 1 row | block, 1 row | block, 1 row |

For `@gate`, an unsupported control is a control it enforces. The test sets `identity_required` with no identity, and `@gate` raises `IdentityRequiredError`. The other four surfaces refuse the policy.

## Open gaps

With the log busy or unwritable, `to_verdict`, the gateway and the Claude Code hook raise `sqlite3.OperationalError` instead of returning a block, and no row exists. A host that treats an exception as "continue" would run the call. The plugin wrapper turns a failed hook into a block with `|| exit 2`; a hook command wired by hand needs the same.
The tests for these six cells are strict `xfail`, so they fail the suite on the day a surface starts returning a block.

## Limits

The table covers one failure at a time and the in-process entry points. It does not cover a crash of the host process, a full disk, or a second failure while the first is handled.
