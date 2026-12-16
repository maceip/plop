"""Work order M: legacy stealth/referee equivalence before removal."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_adapters  # noqa: E402
import runtime_executor  # noqa: E402
import runtime_operations  # noqa: E402


class MigrationTests(unittest.TestCase):
    def test_common_operations_do_not_require_profile_switch(self):
        self.assertFalse(hasattr(runtime_operations, "SAPPER_PROFILE"))
        self.assertTrue(callable(runtime_operations.submit_operation))
        self.assertTrue(callable(runtime_adapters.StandardAdapters))

    def test_executor_contains_reusable_local_policy(self):
        request = runtime_executor.ExecutionRequest(
            argv=("printf", "ok"), cwd=Path.cwd(), timeout_seconds=5)
        result = runtime_executor.Executor().run(request)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"ok")

    def test_referee_is_not_a_runtime_dependency(self):
        for module in (runtime_adapters, runtime_operations,
                       runtime_executor):
            with self.subTest(module=module.__name__):
                source = Path(module.__file__).read_text(encoding="utf-8")
                self.assertNotIn("referee", source.lower())

    def test_no_legacy_stealth_profile_environment_in_runtime_modules(self):
        for name in ("runtime_adapters.py", "runtime_operations.py",
                     "runtime_recovery.py", "runtime_executor.py"):
            source = (ROOT / "lib" / name).read_text(encoding="utf-8")
            self.assertNotIn("SAPPER_PROFILE=", source)


if __name__ == "__main__":
    unittest.main()
