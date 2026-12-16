# Unified core migration (work order M)

The A–O plan requires one production operation path.  The old optional
`stealth`/`referee` surfaces have been removed after equivalence tests.  This
migration is now complete in code, not only in intent: the modules are deleted,
the `SAPPER_PROFILE` switch is gone, and `bench`/`auto` submit typed operations
to the durable engagement store.

| Former surface | Replacement |
|---|---|
| `lib/stealth.py` HTTP/TCP primitives | `lib/arena.py` `RuntimePath` over `lib/runtime_adapters.py` |
| `lib/stealth_policy.py` bounded local execution | `lib/runtime_executor.py` |
| `lib/stealth-exec.py` | ordinary runtime/executor entry points |
| `SAPPER_PROFILE=stealth` | removed; normal operation path has no profile switch |
| `sapper --stealth` / `bench --stealth` flags | removed; the runtime path is always on |
| `lib/referee.py`, `lib/referee_service.py` | `evaluation/referee.py`, `evaluation/referee_service.py` (evaluation-only) |

The `sapper stealth` command name is retained because workers already use it;
it is no longer a mode, just the operator surface over durable operations:

- `sapper stealth authorize` binds a challenge to an engagement grant.
- `sapper stealth budget` reads the shared engagement budget.
- `sapper stealth probe|ports|web-check|auth` submit typed operations.
- `lib/stealth.py`, `lib/stealth_policy.py`, and `lib/stealth-exec.py` are
  deleted from the tree.  Nothing imports them.

## Equivalence gates

- `tests/test_bench_runtime_lifecycle.py` verifies every bench challenge binds
  the durable runtime before graph work and releases only its lease at close.
- `tests/test_unified_core_migration.py` verifies the common operation path
  has no profile-switch dependency.
- `tests/test_runtime_adapters.py` verifies per-session cookies, explicit
  redirects, bound destinations, and measured request/byte accounting.
- `tests/test_runtime_operations.py` verifies idempotent submission,
  durable evidence, stale-fence denial, and uncertain recovery.
- `tests/test_runtime_executor.py` verifies bounded local execution.
- `evaluation/referee_adapter.py --self-test` verifies strict evaluation
  parsing without making the referee a runtime actor.

No detection-resistance or stealth claim is made by this migration.
