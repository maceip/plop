"""Local-only launch/lifecycle regressions: no model calls or target traffic."""
import contextlib
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import _settings_patch  # noqa: E402
import sapper  # noqa: E402
import stealth  # noqa: E402
import stealth_policy  # noqa: E402


class LocalCase(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.stack.enter_context(mock.patch.dict(os.environ, {"PATH": os.defpath, "TEST_SENTINEL": "kept"}, clear=True))
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        for target in ("socket.create_connection", "socket.getaddrinfo", "urllib.request.urlopen",
                       "subprocess.run", "subprocess.Popen"):
            self.stack.enter_context(mock.patch(target, side_effect=AssertionError("unexpected live boundary: " + target)))
        self.stack.enter_context(mock.patch.object(stealth.Ledger, "_enable_cleanup_signals"))

    def deployment(self):
        root = self.root / "protected deployment"
        root.mkdir(mode=0o700, exist_ok=True)
        # Copy inspected implementation files only into a disposable operator fixture.
        # Model/executor launches remain mocked even with these real script contents.
        for name, source in (("stealth-policy.py", "stealth_policy.py"),
                             ("stealth_policy.py", "stealth_policy.py"),
                             ("stealth-exec.py", "stealth-exec.py"), ("sapper.py", "sapper.py")):
            path = root / name
            path.write_text((ROOT / "lib" / source).read_text(encoding="utf-8"), encoding="utf-8")
            path.chmod(0o600)
        templates = root / "templates"
        templates.mkdir(mode=0o700, exist_ok=True)
        (templates / "reason.md").write_text("protected reason {goal}", encoding="utf-8")
        (templates / "reason.md").chmod(0o600)
        settings = root / "settings.json"
        _settings_patch.apply_stealth_settings(settings, str(root / "stealth-policy.py"),
                                               str(root / "stealth-exec.py"))
        settings.chmod(0o600)
        os.environ.update({"SAPPER_PROFILE": "stealth", "SAPPER_STEALTH_ROOT": str(root),
                           "SAPPER_STEALTH_SETTINGS": str(settings), "SAPPER_STEALTH_TEMPLATES": str(templates)})
        return SimpleNamespace(root=root, settings=settings, templates=templates)

    def model_call(self, **kwargs):
        return sapper.run_claude("local test prompt", model="test-model", timeout=17,
                                skip_permissions=False, append_system="existing system instructions",
                                cwd=self.root, **kwargs)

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
        self.assertEqual(json.loads(data["result"]), reply)
        self.assertIn(json.dumps(reply), self.output.getvalue())

    def test_raw_false_is_rejected_and_returns_nonzero(self):
        store = self.graph()
        reply = {"correct": False, "awarded": 0}
        self.assertEqual(self.flag(store, "flag{observed}", reply), 1)
        data = sapper._find_flag_fact(store, "flag{observed}")["data"]
        self.assertEqual(data["status"], "rejected")
        self.assertEqual(json.loads(data["result"]), reply)
        self.assertIn(json.dumps(reply), self.output.getvalue())

    def test_malformed_replies_are_recorded_as_failures(self):
        store = self.graph()
        for index, reply in enumerate((None, [], {}, {"correct": "true"}, {"correct": 1},
                                       {"status": 200, "result": {"correct": True}})):
            with self.subTest(reply=reply):
                value = f"flag{{observed-{index}}}"
                with self.assertRaisesRegex(sapper.FGError, "boolean 'correct'"):
                    self.flag(store, value, reply)
                data = sapper._find_flag_fact(store, value)["data"]
                self.assertEqual(data["status"], "rejected")
                self.assertIn("boolean 'correct'", data["result"])

    def test_bridged_api_failure_is_recorded_before_raising(self):
        store = self.graph()
        args = sapper.build_parser().parse_args([
            "--store", str(store.root), "flag", "flag{observed}", "-c", "c1", "--submit",
        ])
        arena = sapper._load_arena_module()
        with mock.patch.object(sapper, "_arena_client", side_effect=arena.ArenaError("offline test failure")):
            with self.assertRaisesRegex(sapper.FGError, "offline test failure"):
                sapper.cmd_flag(args)
        self.assertEqual(sapper._find_flag_fact(store, "flag{observed}")["data"]["status"], "rejected")

    def test_arena_prints_raw_lists_and_objects(self):
        store = self.graph()
        for action, method, reply in (("challenges", "list_challenges", [{"unique_code": "c1"}]),
                                      ("hint", "get_hint", {"unique_code": "c1", "hint": "observed"})):
            with self.subTest(action=action), mock.patch.object(sapper, "_arena_client") as client:
                getattr(client.return_value, method).return_value = reply
                args = sapper.build_parser().parse_args(["--store", str(store.root), "arena", action, "c1"])
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(sapper.cmd_arena(args), 0)
                self.assertEqual(json.loads(output.getvalue()), reply)


class StealthCommandTests(LocalCase):
    def test_parser_preserves_fixed_arguments_literally(self):
        store = self.graph()
        os.environ["SAPPER_PROFILE"] = "stealth"
        fixed = ["probe", "--headers", '{"X-Note":"literal ; $(no)"}', "--",
                 "http://127.0.0.1:18181/declared?x=a;b"]
        for separator in ([], ["--"]):
            with self.subTest(separator=separator):
                args = sapper.build_parser().parse_args(["--store", str(store.root), "stealth", *separator, *fixed])
                self.assertIs(args.func, sapper.cmd_stealth)
                self.assertEqual(args.stealth_command, separator + fixed)
                with mock.patch.object(stealth, "main", return_value=0) as broker, \
                        mock.patch.object(sapper.Path, "cwd", return_value=self.root):
                    self.assertEqual(args.func(args), 0)
                broker.assert_called_once_with(["--store", str(store.root.resolve()), *fixed])

    def test_agent_cannot_authorize_or_access_referee_policy_or_another_store(self):
        store = self.graph()
        other = self.graph("other/.sapper")
        os.environ["SAPPER_PROFILE"] = "stealth"
        commands = [["authorize"], ["referee"], ["policy-check", "pwd"],
                    ["--", "--store", str(other.root), "budget"]]
        with mock.patch.object(stealth, "main") as broker, \
                mock.patch.object(sapper.Path, "cwd", return_value=self.root):
            for command in commands:
                with self.subTest(command=command), self.assertRaises(sapper.FGError):
                    args = sapper.build_parser().parse_args(["--store", str(store.root), "stealth", *command])
                    sapper.cmd_stealth(args)
            args = sapper.build_parser().parse_args(["--store", str(other.root), "stealth", "budget"])
            with self.assertRaisesRegex(sapper.FGError, "current challenge directory"):
                sapper.cmd_stealth(args)
            broker.assert_not_called()

    def test_bench_stealth_default_and_explicit_switch(self):
        self.assertFalse(sapper.build_parser().parse_args(["bench"]).stealth)
        self.assertTrue(sapper.build_parser().parse_args(["bench", "--stealth"]).stealth)
        os.environ["SAPPER_PROFILE"] = "stealth"
        self.assertTrue(sapper.build_parser().parse_args(["bench"]).stealth)

    def test_actual_hook_denies_raw_network_scanners_and_control_commands(self):
        for command in ("curl http://127.0.0.1:18181/declared", "nmap 127.0.0.1", "sqlmap -u http://target",
                        "python3 -c 'import socket'", "env SAPPER_PROFILE=normal sapper stealth authorize",
                        "sapper stealth authorize --challenge c1 --target 127.0.0.1:18181",
                        "sapper stealth referee", "sapper stealth policy-check pwd"):
            with self.subTest(command=command):
                reply = stealth_policy.hook({"tool_name": "Bash", "cwd": str(self.root),
                                             "tool_input": {"command": command}})["hookSpecificOutput"]
                self.assertEqual(reply["permissionDecision"], "deny")
                self.assertNotIn("updatedInput", reply)
        allowed = stealth_policy.hook({"tool_name": "Bash", "cwd": str(self.root),
                                       "tool_input": {"command": "sapper stealth budget"}})["hookSpecificOutput"]
        self.assertEqual(allowed["permissionDecision"], "allow")
        self.assertIn("stealth-exec.py", allowed["updatedInput"]["command"])


class ProtectedLaunchTests(LocalCase):
    def test_all_retries_have_protected_settings_doctrine_and_scoped_env(self):
        deployment = self.deployment()
        os.environ.update(SAPPER_BIN="custom-model --test-marker", SAPPER_RETRY_MODEL="1",
                          SAPPER_STEALTH_EXEC="/untrusted/wrapper", SAPPER_READER_SAPPER_SCRIPT="/untrusted/sapper")
        before = os.environ.copy()
        with mock.patch.object(sapper, "_run_engine_once", side_effect=[sapper.FGError("temporary failure"),
                                                                       {"result": "observed"}]) as run, \
                mock.patch.object(sapper.time, "sleep"):
            self.assertEqual(self.model_call(), {"result": "observed"})
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            argv, prompt, timeout, cwd, engine = call.args
            self.assertEqual(argv[:2], ["custom-model", "--test-marker"])
            self.assertEqual(argv[argv.index("--settings") + 1], str(deployment.settings))
            self.assertEqual(argv.count("--settings"), 1)
            self.assertEqual(argv[argv.index("--model") + 1], "test-model")
            self.assertNotIn("--dangerously-skip-permissions", argv)
            system = argv[argv.index("--append-system-prompt") + 1]
            self.assertIn("existing system instructions", system)
            self.assertIn(sapper.STEALTH_DOCTRINE, system)
            self.assertEqual((prompt, timeout, cwd, engine), ("local test prompt", 17, self.root, "custom-model"))
            env = call.kwargs["env"]
            self.assertIsNot(env, os.environ)
            self.assertEqual(env["SAPPER_PROFILE"], "stealth")
            self.assertEqual(env["SAPPER_STEALTH_SETTINGS"], str(deployment.settings))
            self.assertEqual(env["SAPPER_STEALTH_EXEC"], str(deployment.root / "stealth-exec.py"))
            self.assertEqual(env["SAPPER_READER_SAPPER_SCRIPT"], str(deployment.root / "sapper.py"))
            self.assertEqual(env["TEST_SENTINEL"], "kept")
        self.assertEqual(dict(os.environ), before)

    def test_engine_subprocess_receives_the_same_protected_env(self):
        deployment = self.deployment()
        with mock.patch.object(sapper.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout='{"result":"observed"}', stderr="")) as run:
            self.assertEqual(self.model_call(), {"result": "observed"})
        self.assertEqual(run.call_args.kwargs["env"]["SAPPER_STEALTH_SETTINGS"], str(deployment.settings))
        self.assertEqual(run.call_args.kwargs["timeout"], 17)
        self.assertEqual(run.call_args.kwargs["cwd"], str(self.root))

    def test_default_layout_and_explicit_settings_override(self):
        deployment = self.deployment()
        del os.environ["SAPPER_STEALTH_SETTINGS"]
        self.assertEqual(sapper._stealth_model_options()["settings"], str(deployment.root / "settings.json"))
        alternate = deployment.root / "operator-settings.json"
        alternate.write_text(deployment.settings.read_text(encoding="utf-8"), encoding="utf-8")
        alternate.chmod(0o600)
        with mock.patch.object(sapper, "_run_engine_once", return_value={"result": ""}) as run:
            self.model_call(settings=str(alternate))
        self.assertEqual(run.call_args.kwargs["env"]["SAPPER_STEALTH_SETTINGS"], str(alternate))
        self.assertIn(str(alternate), run.call_args.args[0])

    def test_nonstealth_launch_is_unchanged(self):
        os.environ["SAPPER_BIN"] = "test-wrapper --marker"
        with mock.patch.object(sapper, "_stealth_model_options", side_effect=AssertionError("must not preflight")), \
                mock.patch.object(sapper, "_run_engine_once", return_value={"result": ""}) as run:
            sapper.run_claude("prompt", model="m", timeout=9, skip_permissions=True,
                              append_system="original", cwd=self.root)
        run.assert_called_once_with(["test-wrapper", "--marker", "-p", "--output-format", "json", "--model", "m",
                                     "--dangerously-skip-permissions", "--append-system-prompt", "original"],
                                    "prompt", 9, self.root, "test-wrapper")

    def test_missing_or_writable_protected_files_fail_before_launch(self):
        deployment = self.deployment()
        with mock.patch.object(sapper, "_run_engine_once") as run:
            for path in (deployment.settings, deployment.root / "stealth-policy.py",
                         deployment.root / "stealth-exec.py", deployment.root / "sapper.py"):
                text = path.read_text(encoding="utf-8")
                with self.subTest(missing=path.name):
                    path.unlink()
                    with self.assertRaises(sapper.FGError):
                        self.model_call()
                    path.write_text(text, encoding="utf-8")
                    path.chmod(0o600)
                for mode in (0o620, 0o602):
                    with self.subTest(writable=path.name, mode=mode):
                        path.chmod(mode)
                        with self.assertRaisesRegex(sapper.FGError, "group/world-writable"):
                            self.model_call()
                        path.chmod(0o600)
            run.assert_not_called()

    def test_hook_validation_uses_full_command_not_a_marker_substring(self):
        deployment = self.deployment()
        valid = json.loads(deployment.settings.read_text(encoding="utf-8"))
        command = shlex.join([sys.executable, str(deployment.root / "stealth-policy.py"), "pretooluse"])
        invalid = [[], {}, {"disableAllHooks": True, **valid}]
        for matcher, hook in (("Read", {"type": "command", "command": command}),
                              ("Bash", {"type": "command", "command": "echo " + command}),
                              ("Bash", {"type": "command", "command": command + " && true"}),
                              ("Bash", {"type": "command", "command": command, "async": True}),
                              ("Bash", {"type": "prompt", "command": command})):
            invalid.append({"hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [hook]}]}})
        with mock.patch.object(sapper, "_run_engine_once") as run:
            for data in invalid:
                with self.subTest(settings=data):
                    deployment.settings.write_text(json.dumps(data), encoding="utf-8")
                    with self.assertRaises(sapper.FGError):
                        self.model_call()
            run.assert_not_called()
        valid["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = shlex.join([
            sys.executable, str(deployment.root / "stealth_policy.py"), "pretooluse",
        ])
        deployment.settings.write_text(json.dumps(valid), encoding="utf-8")
        self.assertEqual(sapper._stealth_model_options()["settings"], str(deployment.settings))

    def test_paths_must_be_absolute_and_deployment_directory_protected(self):
        deployment = self.deployment()
        for key, value in (("SAPPER_STEALTH_ROOT", "relative"), ("SAPPER_STEALTH_SETTINGS", "settings.json"),
                           ("SAPPER_STEALTH_TEMPLATES", "templates")):
            with self.subTest(key=key), mock.patch.dict(os.environ, {key: value}):
                with self.assertRaises(sapper.FGError):
                    sapper._stealth_model_options()
        deployment.root.chmod(0o720)
        with self.assertRaisesRegex(sapper.FGError, "protected deployment directory"):
            sapper._stealth_model_options()
        deployment.root.chmod(0o700)

    def test_protected_templates_ignore_workspace_override_without_fallback(self):
        deployment = self.deployment()
        untrusted = self.root / "workspace templates"
        untrusted.mkdir()
        (untrusted / "reason.md").write_text("untrusted legacy prompt", encoding="utf-8")
        self.assertEqual(sapper._load_template(untrusted, "reason.md"), "protected reason {goal}")
        (deployment.templates / "reason.md").unlink()
        with self.assertRaisesRegex(sapper.FGError, "template not found"):
            sapper._load_template(untrusted, "reason.md")
        del os.environ["SAPPER_PROFILE"]
        self.assertEqual(sapper._load_template(untrusted, "reason.md"), "untrusted legacy prompt")

    def test_commander_auto_hire_and_fleet_fail_closed_without_setup(self):
        os.environ.update(SAPPER_PROFILE="stealth", SAPPER_STEALTH_ROOT=str(self.root / "missing"))
        parser = sapper.build_parser()
        calls = [lambda: sapper._hire_worker({"session": "test", "root": "runs"}, "c1", 1),
                 lambda: sapper._fleet_pane_command({"root": "runs"}, {"type": "command"}),
                 lambda: sapper.cmd_command(parser.parse_args(["command", "--minutes", "1"])),
                 lambda: sapper.cmd_auto(parser.parse_args(["auto"]))]
        with mock.patch.object(sapper, "_tmux") as tmux, mock.patch.object(sapper, "_run_engine_once") as engine:
            for call in calls:
                with self.subTest(call=call), self.assertRaises(sapper.FGError):
                    call()
            tmux.assert_not_called()
            engine.assert_not_called()

    def test_hired_worker_uses_protected_env_and_literal_arguments(self):
        deployment = self.deployment()
        cfg = {"session": "test", "root": "runs", "_base_dir": str(self.root)}
        commands = []

        def tmux(*args, **_kwargs):
            if args[0] == "load-buffer":
                commands.append(Path(args[1]).read_text(encoding="utf-8"))
            return SimpleNamespace(returncode=0, stdout="")

        with mock.patch.object(sapper, "_active_workers", return_value=set()), \
                mock.patch.object(sapper, "_tmux", side_effect=tmux):
            self.assertTrue(sapper._hire_worker(cfg, "c1", 2, extra="--model 'literal;model'"))
        argv = shlex.split(commands[0])
        self.assertEqual(argv[:3], ["cd", str(self.root / "runs/c1"), "&&"])
        self.assertIn("SAPPER_STEALTH_SETTINGS=" + str(deployment.settings), argv)
        self.assertIn(str(deployment.root / "sapper.py"), argv)
        self.assertEqual(argv[argv.index("--model") + 1], "literal;model")
        self.assertEqual(argv[argv.index("--store") + 1], str(self.root / "runs/c1/.sapper"))

    def test_fleet_worker_propagates_protected_env_and_rejects_shell_panes(self):
        deployment = self.deployment()
        cfg = {"root": "runs", "deadline": "2026-12-13T13:00:00"}
        command = sapper._fleet_pane_command(cfg, {"type": "auto:c1"}, base_dir=self.root)
        argv = shlex.split(command)
        self.assertEqual(argv[:3], ["cd", str(self.root / "runs/c1"), "&&"])
        self.assertIn("SAPPER_PROFILE=stealth", argv)
        self.assertIn("SAPPER_STEALTH_SETTINGS=" + str(deployment.settings), argv)
        self.assertIn(str(deployment.root / "sapper.py"), argv)
        with self.assertRaisesRegex(sapper.FGError, "arbitrary shell"):
            sapper._fleet_pane_command(cfg, {"type": "shell", "command": "curl target"})


class ImmutableGrantTests(LocalCase):
    def test_restart_reuses_exact_scope_without_renewing_counters(self):
        arena = sapper._load_arena_module()
        root = self.root / ".sapper"
        addrs = ["127.0.0.1:18181", "127.0.0.1:18182"]
        os.environ["SAPPER_STEALTH_ALLOW_PRIVATE"] = "1"
        with mock.patch.object(arena, "authorize_stealth", wraps=arena.authorize_stealth) as authorize:
            arena.require_stealth(root, "c1", addrs)
            ledger = stealth.Ledger(root)
            ledger.request()
            ledger.connection()
            snapshot = ledger.state_path.read_bytes()
            arena.require_stealth(root, "c1", list(reversed(addrs)))
            authorize.assert_called_once_with(root.resolve(), "c1", addrs)
        self.assertEqual(ledger.state_path.read_bytes(), snapshot)
        self.assertEqual(ledger.load()["requests"], 1)
        self.assertTrue(ledger.grant().allow_private)
        for challenge, addresses in (("c2", addrs), ("c1", [addrs[0]]), ("c1", ["127.0.0.2:18181"])):
            with self.subTest(challenge=challenge, addresses=addresses), \
                    self.assertRaisesRegex(sapper.FGError, "exact challenge and target set"):
                arena.require_stealth(root, challenge, addresses)
            self.assertEqual(ledger.state_path.read_bytes(), snapshot)

    def test_malformed_start_scope_fails_as_fgerror_before_creation(self):
        arena = sapper._load_arena_module()
        root = self.root / ".sapper"
        for challenge, addresses in (("../outside", ["127.0.0.1:80"]), ("c1", []), ("c1", None),
                                     ("c1", "127.0.0.1:80"), ("c1", ["http://127.0.0.1:80/"]),
                                     ("c1", ["127.0.0.1:notaport"]), ("c1", [None])):
            with self.subTest(challenge=challenge, addresses=addresses), self.assertRaises(sapper.FGError):
                arena.require_stealth(root, challenge, addresses)
            self.assertFalse((root / "stealth-state.json").exists())

    def test_cleanup_removes_only_registered_artifacts_and_preserves_grant(self):
        root = self.root / ".sapper"
        sapper._load_arena_module().require_stealth(root, "c1", ["127.0.0.1:18181"])
        ledger = stealth.Ledger(root)
        ledger.request()
        artifact = self.root / "registered.tmp"
        artifact.write_text("only ours", encoding="utf-8")
        unrelated = self.root / "unrelated.txt"
        unrelated.write_text("keep", encoding="utf-8")
        ledger.artifact(artifact)
        ledger.cookie_path.write_text("test session material", encoding="utf-8")
        sapper._stealth_cleanup(sapper.Store(root))
        self.assertFalse(artifact.exists())
        self.assertFalse(ledger.cookie_path.exists())
        self.assertTrue(unrelated.exists())
        self.assertEqual(ledger.load()["requests"], 1)
        self.assertEqual(ledger.grant().addresses, ("127.0.0.1:18181",))
        with mock.patch.object(stealth.Ledger, "cleanup", side_effect=stealth.StealthError("retained")):
            with self.assertRaisesRegex(sapper.FGError, "stealth cleanup failed.*retained"):
                sapper._stealth_cleanup(sapper.Store(root))

    def test_graph_initialization_keeps_preexisting_grant_but_not_foreign_files(self):
        arena = sapper._load_arena_module()
        store = sapper.Store(self.root / ".sapper")
        addrs = ["127.0.0.1:18181"]
        arena.require_stealth(store.root, "c1", addrs)
        with self.assertRaisesRegex(sapper.FGError, "non-empty directory"):
            store.init("test", "normal init remains strict")
        foreign = store.root / "foreign.txt"
        foreign.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(sapper.FGError, "non-empty directory"):
            store.init("test", "stealth init remains strict", stealth=True)
        foreign.unlink()
        sapper._bench_prepare_graph(store, {"unique_code": "c1"}, {}, addrs, stealth=True)
        self.assertEqual(sapper.validate_graph(store), [])
        self.assertEqual(stealth.Ledger(store.root).grant().addresses, tuple(addrs))


class BenchLifecycleTests(LocalCase):
    @contextlib.contextmanager
    def bench(self, *, parallel=1, codes=("c1",)):
        deployment = self.deployment()
        # --stealth must affect only child environments, not this operator process.
        del os.environ["SAPPER_PROFILE"]
        before = os.environ.copy()
        args = sapper.build_parser().parse_args([
            "bench", "--root", str(self.root / "runs"), "--stealth", "--parallel", str(parallel),
            "--minutes-per-challenge", "2", "--max-steps", "3", "--round-gap-seconds", "0",
        ])
        events = []
        client = mock.Mock(base_url="http://arena.invalid")
        client.list_challenges.return_value = [
            {"unique_code": code, "flag_count": 1, "is_completed": False, "container_addr": ["wrong.example:99"]}
            for code in codes
        ]
        addresses = ["127.0.0.1:18181"]
        client.start_challenge.side_effect = lambda code: (events.append(("start", code)) or
                                                          {"container_addr": addresses})
        client.close_challenge.side_effect = lambda code: events.append(("close", code))
        arena = sapper._load_arena_module()
        authorize, prepare, cleanup = arena.authorize_stealth, sapper._bench_prepare_graph, sapper._stealth_cleanup
        processes = []

        def bind(root, code, addrs):
            events.append(("grant", code))
            self.assertIs(addrs, addresses)
            return authorize(root, code, addrs)

        def graph(store, challenge, started, addrs, **kwargs):
            code = challenge["unique_code"]
            events.append(("graph", code))
            ledger = stealth.Ledger(store.root)
            self.assertEqual(ledger.grant().challenge, code)
            self.assertEqual(ledger.grant().addresses, tuple(addresses))
            return prepare(store, challenge, started, addrs, **kwargs)

        def clean(store):
            events.append(("cleanup", store.root.parent.name))
            return cleanup(store)

        def worker(cmd, **kwargs):
            store = sapper.Store(Path(cmd[cmd.index("--store") + 1]))
            code = store.root.parent.name
            events.append(("worker", code))
            self.assertTrue(store.exists())
            self.assertTrue(store.root.is_absolute())
            self.assertEqual(cmd[1], str(deployment.root / "sapper.py"))
            self.assertEqual(kwargs["cwd"], str(store.root.parent))
            self.assertEqual(cmd[cmd.index("--minutes") + 1], "2")
            self.assertEqual(cmd[cmd.index("--max-steps") + 1], "3")
            self.assertEqual(kwargs["env"]["SAPPER_PROFILE"], "stealth")
            self.assertEqual(kwargs["env"]["SAPPER_STEALTH_SETTINGS"], str(deployment.settings))
            self.assertEqual(kwargs["env"]["SAPPER_STEALTH_ROOT"], str(deployment.root))
            self.assertEqual(kwargs["env"]["SAPPER_STEALTH_EXEC"], str(deployment.root / "stealth-exec.py"))
            self.assertEqual(kwargs["env"]["TEST_SENTINEL"], "kept")
            self.assertIsNot(kwargs["env"], os.environ)
            ledger = stealth.Ledger(store.root)
            ledger.request()
            artifact = store.root.parent / "registered.tmp"
            artifact.write_text("test artifact", encoding="utf-8")
            ledger.artifact(artifact)
            proc = mock.Mock(returncode=0)
            proc.poll.return_value = 0
            proc.wait.return_value = 0
            proc.terminate.side_effect = lambda: events.append(("terminate", code))
            processes.append(proc)
            return proc

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sapper, "_arena_client_for_root", return_value=client))
            stack.enter_context(mock.patch.object(sapper, "_load_arena_module", return_value=arena))
            stack.enter_context(mock.patch.object(arena, "authorize_stealth", side_effect=bind))
            graph_mock = stack.enter_context(mock.patch.object(sapper, "_bench_prepare_graph", side_effect=graph))
            cleanup_mock = stack.enter_context(mock.patch.object(sapper, "_stealth_cleanup", side_effect=clean))
            stack.enter_context(mock.patch.object(sapper, "_bench_submit_recorded", return_value=0))
            stack.enter_context(mock.patch.object(sapper.time, "sleep"))
            run = stack.enter_context(mock.patch.object(sapper.subprocess, "run", side_effect=worker))
            popen = stack.enter_context(mock.patch.object(sapper.subprocess, "Popen", side_effect=worker))
            yield SimpleNamespace(args=args, client=client, events=events, run=run, popen=popen,
                                  graph=graph_mock, cleanup=cleanup_mock, processes=processes,
                                  worker=worker, deployment=deployment)
        self.assertEqual(dict(os.environ), before)

    def assert_order(self, events, code, *names):
        positions = [events.index((name, code)) for name in names]
        self.assertEqual(positions, sorted(positions), events)

    def test_serial_and_parallel_bind_before_graph_and_cleanup_before_close(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"c{parallel}",)) as case:
                self.assertEqual(sapper.cmd_bench(case.args), 0)
                code = f"c{parallel}"
                self.assert_order(case.events, code, "start", "grant", "graph", "worker", "cleanup", "close")
                ledger = stealth.Ledger(Path(case.args.root) / code / ".sapper")
                self.assertEqual(ledger.load()["requests"], 1)
                self.assertFalse((ledger.root.parent / "registered.tmp").exists())
                case.client.start_challenge.assert_called_once_with(code)
                case.client.close_challenge.assert_called_once_with(code)

    def test_serial_launch_exception_still_cleans_before_close(self):
        with self.bench() as case:
            def fail(cmd, **kwargs):
                case.worker(cmd, **kwargs)
                raise RuntimeError("mock launch failure")
            case.run.side_effect = fail
            with self.assertRaisesRegex(RuntimeError, "mock launch failure"):
                sapper.cmd_bench(case.args)
            self.assert_order(case.events, "c1", "grant", "graph", "worker", "cleanup", "close")
            self.assertFalse((Path(case.args.root) / "c1/registered.tmp").exists())

    def test_graph_failure_cleans_the_grant_in_both_modes(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"g{parallel}",)) as case:
                case.graph.side_effect = RuntimeError("mock graph failure")
                with self.assertRaisesRegex(sapper.FGError, "mock graph failure"):
                    sapper.cmd_bench(case.args)
                self.assert_order(case.events, f"g{parallel}", "grant", "cleanup", "close")
                case.run.assert_not_called()
                case.popen.assert_not_called()
                self.assertTrue((Path(case.args.root) / f"g{parallel}/.sapper/stealth-state.json").exists())

    def test_nonzero_worker_status_fails_after_cleanup_in_both_modes(self):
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

    def test_parallel_deadline_terminates_then_kills_a_slow_worker_before_cleanup(self):
        with self.bench(parallel=2) as case:
            clock = [100.0]

            def live_worker(cmd, **kwargs):
                proc = case.worker(cmd, **kwargs)
                proc.poll.return_value = None
                proc.wait.side_effect = [sapper.subprocess.TimeoutExpired("mock worker", 5), 0]
                return proc

            case.popen.side_effect = live_worker
            with mock.patch.object(sapper, "deadline_from_args", return_value=101.0), \
                    mock.patch.object(sapper.time, "time", side_effect=lambda: clock[0]), \
                    mock.patch.object(sapper.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
                self.assertEqual(sapper.cmd_bench(case.args), 0)
            self.assert_order(case.events, "c1", "worker", "terminate", "cleanup", "close")
            case.processes[0].kill.assert_called_once_with()
            self.assertEqual(case.processes[0].wait.call_count, 2)

    def test_restarted_bench_rejects_changed_start_addresses_before_graph(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"restart{parallel}",)) as case:
                code = f"restart{parallel}"
                root = Path(case.args.root) / code / ".sapper"
                stealth.Ledger(root).create(stealth.Grant(challenge=code, addresses=("127.0.0.1:18182",)))
                with self.assertRaisesRegex(sapper.FGError, "exact challenge and target set"):
                    sapper.cmd_bench(case.args)
                case.graph.assert_not_called()
                case.run.assert_not_called()
                case.popen.assert_not_called()
                self.assertEqual(stealth.Ledger(root).grant().addresses, ("127.0.0.1:18182",))
                self.assert_order(case.events, code, "cleanup", "close")

    def test_parallel_second_launch_failure_drains_the_running_sibling(self):
        with self.bench(parallel=2, codes=("c1", "c2")) as case:
            def fail_second(cmd, **kwargs):
                if case.processes:
                    raise RuntimeError("second launch failed")
                return case.worker(cmd, **kwargs)
            case.popen.side_effect = fail_second
            with self.assertRaisesRegex(RuntimeError, "second launch failed"):
                sapper.cmd_bench(case.args)
            self.assert_order(case.events, "c2", "grant", "graph", "cleanup", "close")
            self.assert_order(case.events, "c1", "worker", "terminate", "cleanup", "close")
            self.assertEqual(case.client.close_challenge.call_count, 2)
            case.processes[0].wait.assert_called_once_with(timeout=5)

    def test_parallel_poll_failure_still_cleans_all_workers(self):
        with self.bench(parallel=2, codes=("c1", "c2")) as case:
            def broken_poll(cmd, **kwargs):
                proc = case.worker(cmd, **kwargs)
                proc.poll.side_effect = RuntimeError("mock poll failure")
                return proc
            case.popen.side_effect = broken_poll
            with self.assertRaisesRegex(RuntimeError, "mock poll failure"):
                sapper.cmd_bench(case.args)
            for code in ("c1", "c2"):
                self.assert_order(case.events, code, "worker", "terminate", "cleanup", "close")
            self.assertEqual(case.client.close_challenge.call_count, 2)

    def test_cleanup_failure_does_not_skip_close_or_sibling_cleanup(self):
        with self.bench(parallel=2, codes=("c1", "c2")) as case, \
                mock.patch.object(stealth.Ledger, "cleanup", side_effect=stealth.StealthError("retained test artifact")):
            with self.assertRaisesRegex(sapper.FGError, "retained test artifact"):
                sapper.cmd_bench(case.args)
            for code in ("c1", "c2"):
                self.assert_order(case.events, code, "worker", "cleanup", "close")
            self.assertEqual(case.cleanup.call_count, 2)
            self.assertEqual(case.client.close_challenge.call_count, 2)
            self.assertIn("stealth cleanup failed", self.output.getvalue())

    def test_malformed_start_never_prepares_graph_or_launches(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel, codes=(f"bad{parallel}",)) as case:
                case.client.start_challenge.side_effect = None
                case.client.start_challenge.return_value = {"container_addr": "127.0.0.1:18181"}
                with self.assertRaisesRegex(sapper.FGError, "non-empty list"):
                    sapper.cmd_bench(case.args)
                case.graph.assert_not_called()
                case.run.assert_not_called()
                case.popen.assert_not_called()
                self.assert_order(case.events, f"bad{parallel}", "cleanup", "close")

    def test_stealth_start_failure_is_not_retried_indefinitely(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel), self.bench(parallel=parallel) as case:
                case.client.start_challenge.side_effect = sapper.FGError("max active test cap")
                with self.assertRaisesRegex(sapper.FGError, "max active test cap"):
                    sapper.cmd_bench(case.args)
                case.client.start_challenge.assert_called_once_with("c1")
                case.client.close_challenge.assert_not_called()
                case.graph.assert_not_called()
                case.run.assert_not_called()
                case.popen.assert_not_called()

    def test_bench_rejects_missing_setup_before_arena_contact(self):
        for parallel in (1, 2):
            with self.subTest(parallel=parallel):
                args = sapper.build_parser().parse_args(["bench", "--stealth", "--parallel", str(parallel)])
                with mock.patch.dict(os.environ, {"SAPPER_STEALTH_ROOT": str(self.root / "missing")}), \
                        mock.patch.object(sapper, "_arena_client_for_root") as client:
                    with self.assertRaises(sapper.FGError):
                        sapper.cmd_bench(args)
                    client.assert_not_called()

    def test_nonstealth_bench_keeps_legacy_launch_without_grant_or_environment_override(self):
        args = sapper.build_parser().parse_args(["bench", "--root", str(self.root / "legacy"), "--round-gap-seconds", "0"])
        client = mock.Mock(base_url="http://arena.invalid")
        challenge = {"unique_code": "c1", "is_completed": False}
        client.list_challenges.side_effect = [[challenge], [{**challenge, "is_completed": True}],
                                               [{**challenge, "is_completed": True}]]
        client.start_challenge.return_value = {"container_addr": ["127.0.0.1:18181"]}
        with mock.patch.object(sapper, "_arena_client_for_root", return_value=client), \
                mock.patch.object(sapper, "_stealth_model_options", side_effect=AssertionError("no stealth preflight")), \
                mock.patch.object(sapper, "_stealth_cleanup") as cleanup, \
                mock.patch.object(sapper, "_bench_submit_recorded", return_value=0), \
                mock.patch.object(sapper.time, "sleep"), \
                mock.patch.object(sapper.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertEqual(sapper.cmd_bench(args), 0)
        self.assertNotIn("env", run.call_args.kwargs)
        self.assertEqual(run.call_args.args[0][1], str(Path(sapper.__file__).resolve()))
        cleanup.assert_not_called()
        self.assertFalse((Path(args.root) / "c1/.sapper/stealth-state.json").exists())


if __name__ == "__main__":
    unittest.main()
