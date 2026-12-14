"""Work order C: bounded, shell-free, protected local execution."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import runtime_executor as executor  # noqa: E402


class ExecutorCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()


class ReaderTests(ExecutorCase):
    def test_open_regular_rejects_symlinks_and_non_regular(self):
        real = self.root / "real.txt"
        real.write_text("hello")
        link = self.root / "link.txt"
        link.symlink_to(real)
        self.assertEqual(executor.open_regular(real), b"hello")
        with self.assertRaisesRegex(executor.ExecutorError, "not a regular file|cannot open"):
            executor.open_regular(link)
        directory = self.root / "dir"
        directory.mkdir()
        with self.assertRaises(errors := executor.ExecutorError):  # noqa: F841
            executor.open_regular(directory)

    def test_workspace_paths_reject_escape_tilde_and_private_dirs(self):
        workspace = (self.root / "work").resolve()
        workspace.mkdir()
        (workspace / "a.txt").write_text("a")
        (workspace / ".ssh").mkdir()
        (workspace / ".ssh" / "id").write_text("secret")
        self.assertEqual(executor.safe_workspace_path("a.txt", workspace), workspace / "a.txt")
        for raw in ("../outside", "/etc/passwd", "~/.x", "", "-"):
            with self.subTest(raw=raw), self.assertRaises(executor.ExecutorError):
                executor.safe_workspace_path(raw, workspace)
        with self.assertRaisesRegex(executor.ExecutorError, "private credential"):
            executor.safe_workspace_path(".ssh/id", workspace)

    def test_read_paths_is_bounded(self):
        for index in range(3):
            (self.root / f"f{index}").write_text("x" * 100)
        data = executor.read_paths([f"f{index}" for index in range(3)], self.root, limit=250)
        self.assertEqual(sum(len(value) for value in data.values()), 250)
        with self.assertRaisesRegex(executor.ExecutorError, "at most"):
            executor.read_paths([f"f{index}" for index in range(3)] * 8, self.root)

    def test_list_directory_is_bounded_and_sorted(self):
        for name in ("b", "a", ".hidden"):
            (self.root / name).write_text("x")
        self.assertEqual(executor.list_directory(".", self.root), ["a", "b"])
        self.assertEqual(executor.list_directory(".", self.root, include_hidden=True), [".hidden", "a", "b"])


class EnvironmentTests(ExecutorCase):
    def test_sanitized_environment_drops_foreign_secrets(self):
        os.environ["SECRET_TARGET_PASSWORD"] = "hunter2"
        try:
            env = executor.sanitized_environment()
        finally:
            del os.environ["SECRET_TARGET_PASSWORD"]
        self.assertNotIn("SECRET_TARGET_PASSWORD", env)
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["HOME"], "/nonexistent")

    def test_sapper_profile_and_extra_are_explicit(self):
        os.environ["BENCHMARK_BASE_URL"] = "https://arena.invalid"
        try:
            env = executor.sanitized_environment(sapper=True, extra={"SAPPER_MODEL": "m"})
        finally:
            del os.environ["BENCHMARK_BASE_URL"]
        self.assertEqual(env["BENCHMARK_BASE_URL"], "https://arena.invalid")
        self.assertEqual(env["SAPPER_MODEL"], "m")
        with self.assertRaises(executor.ExecutorError):
            executor.sanitized_environment(extra={"BAD=KEY": "value"})

    def test_argv_is_never_a_shell_string(self):
        with self.assertRaisesRegex(executor.ExecutorError, "not a shell string"):
            executor.validate_argv("ls -l")
        with self.assertRaisesRegex(executor.ExecutorError, "1-128"):
            executor.validate_argv([])


class ExecutionTests(ExecutorCase):
    def test_output_overrun_is_bounded_and_terminated(self):
        result = executor.run([sys.executable, "-c", "import sys; sys.stdout.write('x'*100000)"],
                              self.root, timeout_seconds=10)
        self.assertEqual(len(result.stdout), executor.MAX_STDOUT_BYTES)
        self.assertTrue(result.truncated)
        self.assertNotEqual(result.returncode, 0)  # terminated rather than drained to the deadline
        self.assertLess(result.duration_seconds, 5)

    def test_capture_is_complete_within_bounds(self):
        result = executor.run([sys.executable, "-c", "print('hello')"], self.root, timeout_seconds=10)
        self.assertEqual(result.stdout, b"hello\n")

    def test_timeout_terminates_the_process_group(self):
        result = executor.run([sys.executable, "-c", "import time; time.sleep(30)"],
                              self.root, timeout_seconds=0.3)
        self.assertTrue(result.timed_out)
        self.assertLess(result.duration_seconds, 5)

    def test_cancellation_terminates_a_long_child(self):
        token = executor.CancellationToken()
        import threading
        threading.Timer(0.3, token.cancel).start()
        result = executor.Executor().run(
            executor.ExecutionRequest(argv=(sys.executable, "-c", "import time; time.sleep(30)"),
                                      cwd=self.root, timeout_seconds=30), cancel=token)
        self.assertTrue(result.cancelled)
        self.assertLess(result.duration_seconds, 5)

    def test_stdin_is_explicit(self):
        result = executor.run([sys.executable, "-c", "import sys; print(sys.stdin.read())"],
                              self.root, timeout_seconds=10, stdin=b"payload")
        self.assertEqual(result.stdout, b"payload\n")

    def test_cwd_root_is_rejected(self):
        with self.assertRaisesRegex(executor.ExecutorError, "filesystem root"):
            executor.run([sys.executable, "-c", "pass"], Path("/"), timeout_seconds=5)


if __name__ == "__main__":
    unittest.main()
