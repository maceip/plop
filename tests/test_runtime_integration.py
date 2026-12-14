"""Work order B integration: arena engagement grants survive graph resets."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import arena  # noqa: E402
import runtime_state as state  # noqa: E402
import sapper  # noqa: E402


class EngagementIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.store_root = self.base / "c1" / ".sapper"
        self.env = mock.patch.dict(os.environ, {"SAPPER_STEALTH_ALLOW_PRIVATE": "1"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_container_addr_becomes_an_operator_grant(self):
        result = arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181"])
        self.assertTrue(result["engagement_id"].startswith("eng_"))
        self.assertEqual(result["addresses"], ["127.0.0.1:18181"])
        self.assertFalse(result["discovery_allowed"])
        self.assertFalse(result["persistence_allowed"])
        control = arena.runtime_control_root(self.store_root)
        self.assertEqual(control, self.base / "c1" / ".sapper-control")
        self.assertTrue((control / state.DB_NAME).exists())

    def test_restart_reuses_scope_and_never_widens_targets(self):
        first = arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181", "127.0.0.1:18182"])
        again = arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18182", "127.0.0.1:18181"])
        self.assertEqual(first["engagement_id"], again["engagement_id"])
        with self.assertRaisesRegex(arena.ArenaError, "exact challenge and target set"):
            arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18183"])
        with self.assertRaisesRegex(arena.ArenaError, "exact challenge and target set"):
            arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181"])

    def test_malformed_scope_is_rejected_before_creation(self):
        for challenge, addresses in (("../bad", ["127.0.0.1:80"]), ("c1", []), ("c1", None),
                                     ("c1", "127.0.0.1:80"), ("c1", ["127.0.0.1"]),
                                     ("c1", ["http://127.0.0.1:80/"])):
            with self.subTest(challenge=challenge, addresses=addresses), \
                    self.assertRaises(arena.ArenaError):
                arena.authorize_engagement(self.store_root, challenge, addresses)
        self.assertFalse((self.base / "c1" / ".sapper-control" / state.DB_NAME).exists())
        # A malformed challenge never creates the control directory that a valid one would.
        self.assertFalse((self.base / "c1" / ".sapper-control" / "runtime-state.sqlite3").exists())

    def test_init_force_preserves_engagement_state(self):
        grant = arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181"])
        control_db = arena.runtime_control_root(self.store_root) / state.DB_NAME
        before = runtime_db_bytes(control_db)
        store = sapper.Store(self.store_root)
        store.init(origin="test", goal="initial goal")
        # A destructive reset removes only the graph, never the sibling control store.
        args = sapper.build_parser().parse_args([
            "--store", str(self.store_root), "init", "--force", "--origin", "test", "--goal", "reset goal",
        ])
        self.assertEqual(sapper.cmd_init(args), 0)
        self.assertTrue((self.store_root / "facts").exists())
        after = runtime_db_bytes(control_db)
        self.assertEqual(after, before)
        reused = arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181"])
        self.assertEqual(reused["engagement_id"], grant["engagement_id"])


class ConcurrentEngagementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.store_root = self.base / "c1" / ".sapper"
        self.env = mock.patch.dict(os.environ, {"SAPPER_STEALTH_ALLOW_PRIVATE": "1"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_parallel_workers_converge_on_one_engagement(self):
        import concurrent.futures
        results = []

        def create(_):
            return arena.authorize_engagement(self.store_root, "c1", ["127.0.0.1:18181"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(create, range(12)))
        self.assertEqual({item["engagement_id"] for item in results}, {results[0]["engagement_id"]})
        self.assertEqual({item["grant_id"] for item in results}, {results[0]["grant_id"]})
        control = arena.runtime_control_root(self.store_root)
        import sqlite3
        conn = sqlite3.connect(str(control / state.DB_NAME))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0], 1)
        finally:
            conn.close()


def runtime_db_bytes(path: Path) -> bytes:
    """Compare logical control state, ignoring SQLite WAL sidecars."""
    import sqlite3
    conn = sqlite3.connect(str(path))
    try:
        rows = conn.execute(
            "SELECT id, authorization_json FROM engagements ORDER BY id").fetchall()
        grants = conn.execute("SELECT id, resource_pattern_json FROM grants ORDER BY id").fetchall()
    finally:
        conn.close()
    return repr((rows, grants)).encode("utf-8")


if __name__ == "__main__":
    unittest.main()
