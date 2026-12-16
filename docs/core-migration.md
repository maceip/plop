# Unified core migration (work order M)

The A–O plan requires one production operation path.  The old optional
`stealth`/`referee` surfaces have been removed after equivalence tests:

| Former surface | Replacement |
|---|---|
| `lib/stealth.py` HTTP/TCP primitives | `lib/runtime_adapters.py` with per-access sessions |
| `lib/stealth_policy.py` bounded local execution | `lib/runtime_executor.py` |
| `lib/stealth-exec.py` | ordinary runtime/executor entry points |
| `SAPPER_PROFILE=stealth` | removed; normal operation path has no profile switch |
| `sapper --stealth` | deprecated compatibility alias only; no alternate mode |
| referee as runtime dependency | `evaluation/referee_adapter.py` only |

Compatibility behavior retained for one documented release cycle:

- `sapper stealth budget` maps to the runtime status surface.
- `sapper stealth` no longer changes authorization or policy mode.
- Direct `lib/stealth.py`, `lib/stealth_policy.py`, and
  `lib/stealth-exec.py` file entry points are gone.  Deployment manifests
  should use the unified runtime modules.

## Equivalence gates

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
