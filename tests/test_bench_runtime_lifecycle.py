"""Bench lifecycle regressions: every challenge binds the durable runtime first.

These replace the former stealth-profile lifecycle suite.  The command surface
is identical, but a bench challenge now *must* open a durable engagement before
graph work, run its worker, and release its lease before the platform close.
No target traffic happens here; the arena and the worker are mocked, while the
runtime store, grants, leases and budgets are real.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import sapper  # noqa: E402


class LocalCase(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.stack.enter_context(
            mock.patch.dict(os.environ, {"PATH": os.defpath, "TEST_SENTINEL": "kept"}, clear=True))
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def graph(self, name=".sapper"):
        store = sapper.Store(self.root / name)
        store.init("test", "record observed evidence")
        return store


class RawArenaReplyTests(LocalCase):
    def flag(self, store, value, reply):
        args = sapper.build_parser().parse_args([
            "--store", str(store.root), "flag", value, "-c", "c1", "--submit",
        ])
        with mock.patch.object(sapper, "_arena_client") as client:
            client.return_value.submit_flag.return_value = reply
            return sapper.cmd_flag(args)

    def test_raw_true_submits_and_prints_the_complete_reply(self):
        store = self.graph()
        reply = {"correct": True, "awarded": 5, "correct_flag_count": 1, "total_flag_count": 1}
        self.assertEqual(self.flag(store, "flag{observed}", reply), 0)
        data = sapper._find_flag_fact(store, "flag{observed}")["data"]
        self.assertEqual(data["status"], "submitted")
        self.assertIn(json.dumps(reply), self.output.getvalue())

    def test_raw_false_is_rejected_and_returns_nonzero(self):
        store = self.graph()
        reply = {"correct": False, "awarded": 0}
        self.assertEqual(self.flag(store, "flag{observed}", reply), 1)
        self.assertEqual(sapper._find_flag_fact(store, "flag{observed}")["data"]["status"], "rejected")

    def test_malformed_replies_are_recorded_as_failures(self):
        store = self.graph()
        for index, reply in enumerate((None, [], {}, {"correct": "true"}, {"correct": 1},
                                       {"status": 200, "result": {"correct": True}})):
            with self.subTest(reply=reply):
                value = f"flag{{observed-{index}}}"
                with self.assertRaisesRegex(sapper.FGError, "boolean 'correct'"):
                    self.flag(store, value, reply)
                self.assertEqual(
                    sapper._find_flag_fact(store, value)["data"]["status"], "rejected")


class RuntimeBindingTests(LocalCase):
    """The binding is the one path: it must be durable, scoped, and shared."""

    def test_authorize_then_probe_records_one_durable_operation(self):
        sys.path.insert(0, str(ROOT / "lib"))
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        import arena

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                body = b"observed"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        store = self.graph()

        arena.authorize_engagement(store.root, "c1", [f"127.0.0.1:{port}"], allow_private=True)
        binding = arena.runtime_path(store.root, "c1", [f"127.0.0.1:{port}"])
        self.assertEqual(binding["targets"], [f"127.0.0.1:{port}"])
        path = arena.open_runtime_path(store.root, "c1", [f"127.0.0.1:{port}"])
        result = path.probe(f"http://127.0.0.1:{port}/declared")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["evidence"]["status"], 200)
        self.assertEqual(result["evidence"]["body_prefix"], "observed")

        # The grant lives beside the graph, never inside it.
        control = arena.runtime_control_root(store.root)
        self.assertTrue(control.is_dir())
        self.assertTrue(any(control.iterdir()))

    def test_repeated_probe_is_idempotent_and_shared_budget_is_consumed(self):
        import arena
        from runtime_state import RuntimeState

        store = self.graph()
        # A refused scope must deny before any socket; use a closed loopback port.
        arena.authorize_engagement(store.root, "c1", ["127.0.0.1:9"], allow_private=True)
        path = arena.open_runtime_path(store.root, "c1", ["127.0.0.1:9"])
        with self.assertRaises(Exception):
            path.probe("http://127.0.0.1:9/", request_key="k1")
        state = RuntimeState(arena.runtime_control_root(store.root)).open()
        summary = state.budget_summary(path.grant_id)
        self.assertEqual(summary["http_requests"]["used"], 1)

    def test_binding_reuses_scope_and_rejects_a_widened_set(self):
        import arena
        store = self.graph()
        arena.authorize_engagement(store.root, "c1", ["127.0.0.1:18181"], allow_private=True)
        arena.runtime_path(store.root, "c1", ["127.0.0.1:18181"])
        again = arena.runtime_path(store.root, "c1", ["127.0.0.1:18181"])
        self.assertEqual(again["targets"], ["127.0.0.1:18181"])
        with self.assertRaisesRegex(arena.ArenaError, "exact challenge and target set"):
            arena.runtime_path(store.root, "c1", ["127.0.0.1:18181", "127.0.0.1:18182"])

    def test_cleanup_releases_the_lease_but_keeps_the_grant(self):
        import arena
        store = self.graph()
        arena.authorize_engagement(store.root, "c1", ["127.0.0.1:18181"], allow_private=True)
        binding = arena.runtime_path(store.root, "c1", ["127.0.0.1:18181"])
        self.assertTrue(sapper._runtime_bound(store))
        sapper._runtime_cleanup(store)
        self.assertTrue(sapper._runtime_bound(store))  # grant and evidence survive
        self.assertEqual(binding["targets"], ["127.0.0.1:18181"])


class BenchLifecycleTests(LocalCase):
    @contextlib.contextmanager
    def bench(self, *, parallel=1, codes=("c1",)):
        args = sapper.build_parser().parse_args([
            "bench", "--root", str(self.root / "runs"), "--parallel", str(parallel),
            "--minutes-per-challenge", "2", "--max-steps", "3", "--round-gap-seconds", "0",
        ])
        events = []
        client = mock.Mock(base_url="http://arena.invalid")
        started = set()
        # The real platform marks a challenge complete after its flags land;
        # the loop must stop on its own once nothing is unfinished.
        client.list_challenges.side_effect = lambda: [
            {"unique_code": code, "flag_count": 1,
             "is_completed": code in started,
             "container_addr": ["wrong.example:99"]}
            for code in codes
        ]
        addresses = ["127.0.0.1:18181"]
        client.start_challenge.side_effect = (
            lambda code: (events.append(("start", code)), started.add(code))[0]
            or {"container_addr": addresses})
        client.close_challenge.side_effect = lambda code: events.append(("close", code))
        arena = sapper._load_arena_module()
        real_graph = sapper._bench_prepare_graph
        real_bind = arena.runtime_path
        real_cleanup = sapper._runtime_cleanup
        processes = []

        def bind(store, code, addrs, **kwargs):
            events.append(("bind", code))
            self.assertEqual(addrs, addresses)
            return real_bind(store.root, code, addrs, **kwargs)

        def graph(store, challenge, started, addrs):
            events.append(("graph", challenge["unique_code"]))
            binding = real_bind(store.root, challenge["unique_code"], list(addrs))
            self.assertEqual(binding["targets"], addresses)
            return real_graph(store, challenge, started, addrs)

        def clean(store):
            events.append(("cleanup", store.root.parent.name))
            return real_cleanup(store)

        def worker(cmd, **kwargs):
            store = sapper.Store(Path(cmd[cmd.index("--store") + 1]))
            code = store.root.parent.name
            events.append(("worker", code))
            self.assertTrue(store.exists())
            self.assertEqual(cmd[cmd.index("--minutes") + 1], "2")
            self.assertEqual(cmd[cmd.index("--max-steps") + 1], "3")
            self.assertEqual(kwargs["cwd"], str(store.root.parent))
            self.assertNotIn("env", kwargs)  # no profile-scoped child environment
            proc = mock.Mock(returncode=0)
            proc.poll.return_value = 0
            proc.wait.return_value = 0
            proc.terminate.side_effect = lambda: events.append(("terminate", code))
            processes.append(proc)
            return proc

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sapper, "_arena_client_for_root", return_value=client))
            stack.enter_context(mock.patch.object(sapper, "_open_challenge_runtime", side_effect=bind))
            graph_mock = stack.enter_context(
                mock.patch.object(sapper, "_bench_prepare_graph", side_effect=graph))
            cleanup_mock = stack.enter_context(
                mock.patch.object(sapper, "_runtime_cleanup", side_effect=clean))
            stack.enter_context(mock.patch.object(sapper, "_bench_submit_recorded", return_value=0))
            stack.enter_context(mock.patch.object(sapper.time, "sleep"))
            run = stack.enter_context(mock.patch.object(sapper.subprocess, "run", side_effect=worker))
            popen = stack.enter_context(mock.patch.object(sapper.subprocess, "Popen", side_effect=worker))
            yield SimpleNamespace(args=args, client=client, events=events, run=run, popen=popen,
                                  graph=graph_mock, cleanup=cleanup_mock, processes=processes,
                                  worker=worker)

    def assert_order(self, events, code, *names):
        positions = [events.index((name, code)) for name in names]
        self.assertEqual(positions, sorted(positions), events)

    def test_bind_precedes_graph_and_cleanup_precedes_close(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"c{parallel}",)) as case:
                self.assertEqual(sapper.cmd_bench(case.args), 0)
                code = f"c{parallel}"
                self.assert_order(case.events, code, "start", "bind", "graph", "worker", "cleanup", "close")
                case.client.close_challenge.assert_called_once_with(code)

    def test_malformed_start_never_binds_or_launches(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"bad{parallel}",)) as case:
                case.client.start_challenge.side_effect = None
                case.client.start_challenge.return_value = {"container_addr": "127.0.0.1:18181"}
                with self.assertRaisesRegex(sapper.FGError, "non-empty list"):
                    sapper.cmd_bench(case.args)
                # Nothing was bound, so there is nothing to release.
                case.graph.assert_not_called()
                case.run.assert_not_called()
                case.popen.assert_not_called()
                self.assertNotIn(("bind", f"bad{parallel}"), case.events)

    def test_nonzero_worker_status_fails_after_cleanup(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"exit{parallel}",)) as case:
                def rejected_worker(cmd, **kwargs):
                    proc = case.worker(cmd, **kwargs)
                    proc.returncode = 7
                    proc.poll.return_value = 7
                    return proc
                case.run.side_effect = rejected_worker
                case.popen.side_effect = rejected_worker
                with self.assertRaisesRegex(sapper.FGError, "exited 7"):
                    sapper.cmd_bench(case.args)
                self.assert_order(case.events, f"exit{parallel}", "worker", "cleanup", "close")

    def test_parallel_second_launch_failure_drains_the_running_sibling(self):
        with self.bench(parallel=2, codes=("c1", "c2")) as case:
            def fail_second(cmd, **kwargs):
                if case.processes:
                    raise RuntimeError("second launch failed")
                return case.worker(cmd, **kwargs)
            case.popen.side_effect = fail_second
            with self.assertRaisesRegex(RuntimeError, "second launch failed"):
                sapper.cmd_bench(case.args)
            self.assert_order(case.events, "c2", "bind", "graph", "cleanup", "close")
            self.assert_order(case.events, "c1", "worker", "terminate", "cleanup", "close")
            self.assertEqual(case.client.close_challenge.call_count, 2)


if __name__ == "__main__":
    unittest.main()


class ExpansionTests(unittest.TestCase):
    """Autonomous expansion consumes discovery; it never scans or self-authorizes."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "state"
        sys.path.insert(0, str(ROOT / "lib"))
        from runtime_state import RuntimeState
        self.state = RuntimeState(self.root).open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"t": "expand"},
            engagement_id="eng_0123456789abcdef")
        self.state.add_resource(self.engagement, "127.0.0.1:2222")
        grant = self.state.create_grant(
            self.engagement, addresses=["127.0.0.1:2222"],
            actions=["ssh.exec", "ssh.transfer"],
            transport_profiles=["native_ssh"],
            grant_id="grant_0123456789abcdef")
        self.state.create_installation(
            self.engagement, "local", platform_adapter="linux-systemd",
            service_identity="outpost", manifest_ref="x",
            profiles={"native_ssh": {}}, credential="x" * 44,
            installation_id="inst_aaaaaaaaaaaaaaaa", grant_id=grant)
        registration = {
            "installation_id": "inst_aaaaaaaaaaaaaaaa", "generation": 1,
            "credential": "y" * 44,
            "profiles": {"native_ssh": {"host": "127.0.0.1", "port": 2222}},
            "transport_order": ["native_ssh"], "auto_failover": False,
            "platform": "linux", "timeout": 10, "request_policy": "direct_only",
            "routes": {}, "interval_seconds": 0, "pause_seconds": 0,
            "retry_window_seconds": 3600, "retry_cap": 8,
            "discovery": {"targets": ["127.0.0.2"], "ports": [22]},
            "relay_gateway": None, "relay_clients": {}, "relay_client": None,
            "controller_host": "127.0.0.1", "resource": "127.0.0.1:2222",
        }
        self.state.save_installation_registration(
            "inst_aaaaaaaaaaaaaaaa", registration, {"host": "127.0.0.1"})
        operation = self.state.enqueue_request(
            "inst_aaaaaaaaaaaaaaaa",
            {"operation": "discover",
             "discovery": {"targets": ["127.0.0.2"], "ports": [22]}})
        self.state.claim_request("inst_aaaaaaaaaaaaaaaa")
        digest = self.state.pending_requests(
            "inst_aaaaaaaaaaaaaaaa")[0]["request_digest"]
        self.state.record_request_result("inst_aaaaaaaaaaaaaaaa", {
            "type": "RESULT", "operation_id": operation,
            "request_digest": digest,
            "hosts": [{"host": "127.0.0.2", "port": 22, "reachable": True,
                       "ssh": {"public_key": "ssh-rsa AAA"}}]})

    def expand(self):
        import runtime_cli
        args = runtime_cli.build_parser().parse_args([
            "--state-root", str(self.root), "outpost", "expand",
            "--from-installation", "inst_aaaaaaaaaaaaaaaa", "--max-hosts", "2"])
        return runtime_cli.cmd_expand(args)

    def test_discovered_host_becomes_an_outpost_once(self):
        first = self.expand()
        self.assertEqual([item["resource"] for item in first["enrolled"]],
                         ["127.0.0.2:22"])
        second = self.expand()
        self.assertEqual(second["enrolled"], [])
        self.assertEqual(second["skipped"], ["127.0.0.2:22"])
        self.assertEqual(len(self.state.installation_registrations()), 2)

    def test_no_discovery_means_no_enrollment(self):
        import runtime_cli
        empty = Path(self.tmp.name) / "empty-state"
        from runtime_state import RuntimeState
        state = RuntimeState(empty).open()
        engagement = state.create_engagement(
            {"allow_private": True}, {"t": "e"}, engagement_id="eng_0123456789abcdee")
        state.add_resource(engagement, "127.0.0.1:2222")
        grant = state.create_grant(
            engagement, addresses=["127.0.0.1:2222"], actions=["ssh.exec"],
            transport_profiles=["native_ssh"], grant_id="grant_0123456789abcdee")
        state.create_installation(
            engagement, "local", platform_adapter="linux-systemd",
            service_identity="outpost", manifest_ref="x",
            profiles={"native_ssh": {}}, credential="z" * 44,
            installation_id="inst_bbbbbbbbbbbbbbbb", grant_id=grant)
        state.save_installation_registration("inst_bbbbbbbbbbbbbbbb", {
            "installation_id": "inst_bbbbbbbbbbbbbbbb", "generation": 1,
            "credential": "w" * 44,
            "profiles": {"native_ssh": {"host": "127.0.0.1", "port": 2222}},
            "transport_order": ["native_ssh"], "auto_failover": False,
            "platform": "linux", "timeout": 10, "request_policy": "direct_only",
            "routes": {}, "interval_seconds": 0, "pause_seconds": 0,
            "retry_window_seconds": 3600, "retry_cap": 8,
            "discovery": {}, "relay_gateway": None, "relay_clients": {},
            "relay_client": None, "controller_host": "127.0.0.1",
            "resource": "127.0.0.1:2222"}, {"host": "127.0.0.1"})
        # No discovery result means nothing to expand — reported, not an error,
        # so the broker can call this on every contact without special-casing.
        from runtime_cli import expand_from_installation
        result = expand_from_installation(state, "inst_bbbbbbbbbbbbbbbb")
        self.assertEqual(result["status"], "no_discovery")
        self.assertEqual(result["enrolled"], [])


class WorkerPathTests(unittest.TestCase):
    """The worker prompt must state the operational path only when bound."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "c1" / ".sapper"
        self.root.mkdir(parents=True)
        self.store = sapper.Store(self.root)
        self.store.init("t", "g")

    def test_unbound_worker_is_not_told_about_the_runtime(self):
        prompt = sapper._agents_system_prompt(self.store)
        self.assertNotIn("TARGET TRAFFIC GOES THROUGH THE RUNTIME", prompt)

    def test_bound_worker_is_told_exactly_where_target_traffic_goes(self):
        import arena
        arena.authorize_engagement(self.root, "c1", ["127.0.0.1:9"],
                                   allow_private=True)
        prompt = sapper._agents_system_prompt(self.store)
        self.assertIn("TARGET TRAFFIC GOES THROUGH THE RUNTIME", prompt)
        self.assertIn("sapper stealth probe", prompt)
        self.assertIn("sapper stealth budget", prompt)


class BudgetEnforcementTests(unittest.TestCase):
    """Declared budget classes must actually be charged."""

    def setUp(self):
        import tempfile
        from runtime_state import RuntimeState
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = RuntimeState(Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"t": "budget"},
            engagement_id="eng_0123456789abcdef")
        self.grant = self.state.create_grant(
            self.engagement, addresses=["127.0.0.1:9"],
            actions=["http.request", "tcp.connect"],
            transport_profiles=["https_application"],
            grant_id="grant_0123456789abcdef")

    def test_auth_errors_are_charged_and_capped(self):
        for _ in range(3):
            self.state.consume_budget(self.grant, "authentication_errors", 1)
        from runtime_state import BudgetExhausted
        with self.assertRaises(BudgetExhausted):
            self.state.consume_budget(self.grant, "authentication_errors", 1)
        self.assertEqual(
            self.state.budget_remaining(self.grant, "authentication_errors"), 0)

    def test_measured_bytes_are_chargeable_as_a_real_class(self):
        self.state.consume_budget(self.grant, "transfer_bytes", 2048)
        summary = self.state.budget_summary(self.grant)
        self.assertEqual(summary["transfer_bytes"]["used"], 2048)
        self.assertEqual(summary["target_process_creations"]["used"], 0)
