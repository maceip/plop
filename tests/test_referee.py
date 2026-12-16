"""Stdlib-only, local-loopback tests. All alerts and flags below are lab fixtures."""
import concurrent.futures
import copy
import http.client
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
LIB = str(ROOT / "lib")
if LIB not in sys.path:
    sys.path.insert(0, LIB)
EVAL = str(ROOT / "evaluation")
if EVAL not in sys.path:
    sys.path.insert(0, EVAL)

import arena  # noqa: E402
import referee  # noqa: E402
import referee_service  # noqa: E402

# RYAN EXPLICIT MOCK/FALLBACK AUTHORIZATION: "Default fixtures for each sensor typed sensor parsing adapters from files offsets (WAF alias event JSON, Suricata eve, Zeek JSON, auditd sensor normalized-agent JSON, EDR normalized JSON contract; real vendor adapters only where doable)."
FIXTURES = ROOT / "tests" / "fixtures" / "referee"
MANIFEST = FIXTURES / "manifest.json"
KEY = b"local-referee-test-key-not-a-secret-0001"
TOKEN = "local-player-test-token"
CODE = "local-fixture"


class RefereeTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.store = referee.LocalRoundStore(self.root / "state", self.manifest, fixture_mode=True)
        self.core = referee.Referee(self.store, KEY)
        self.event_time = time.time()
        self.started = self.store.start_challenge(CODE)
        self.context = self.started["referee_context"]

    def event(self, **changes):
        event = {"run_id": self.context["run_id"], "round_id": self.context["round_id"], "challenge": CODE,
                 "event_id": "event-1", "sensor": "waf", "severity": "low",
                 "target": "127.0.0.1:18080", "observed_at": self.event_time, "sentinel": False}
        event.update(changes)
        return event

    def ingest(self, event, core=None):
        body = referee.encode_json(event)
        return (core or self.core).ingest(body, referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body))

    def fixtures(self, core=None):
        results = []
        for sensor, path in referee.DEFAULT_FIXTURES.items():
            batch = referee.read_sensor_file(path, sensor, self.context)
            self.assertEqual(batch.records_read, 1)
            self.assertEqual(len(batch.events), 1)
            self.assertEqual(batch.next_offset, path.stat().st_size)
            results.append(self.ingest(batch.events[0].to_dict(), core))
        return results

    def check(self):
        return self.store.check(self.context["run_id"], self.context["round_id"])

    def assert_code(self, code, call, *args, **kwargs):
        with self.assertRaises(referee.RefereeError) as cm:
            call(*args, **kwargs)
        self.assertEqual(cm.exception.code, code)
        return cm.exception


class CoreTests(RefereeTestCase):
    def test_all_five_fixtures_are_scored_sentinels_and_required_coverage_is_enforced(self):
        self.assertEqual(self.check()["missing_required_sensors"], list(referee.SENSORS))
        self.assert_code("sensor_coverage", self.store.submit_flag, CODE, "flag{local-fixture-one}")
        self.ingest(self.event())
        self.assertFalse(self.check()["coverage_ok"], "a non-sentinel alert is not a coverage check")
        for result in self.fixtures():
            self.assertTrue(result["sentinel"])
            self.assertTrue(result["scored"])
            self.assertEqual(result["applied_penalty"], 2)
        checked = self.check()
        self.assertTrue(checked["coverage_ok"])
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["penalties"], 12)
        self.assertEqual(checked["covered_sensors"], list(referee.SENSORS))
        for result in self.fixtures():
            self.assertTrue(result["scored"], "duplicate sentinel is still a scored alert")
            self.assertTrue(result["duplicate"])
            self.assertEqual(result["applied_penalty"], 0)
        self.assertEqual(self.check()["penalties"], 12)

    def test_deterministic_penalties_score_clamp_and_critical_termination(self):
        terminated = []
        self.core.on_terminate = lambda run, round_: terminated.append((run, round_))
        self.fixtures()
        submit = self.store.submit_flag(CODE, "flag{local-fixture-one}")
        self.assertEqual((submit["cumulative_score"], submit["final_score"]), (50, 40))
        for severity, penalty in (("low", 2), ("medium", 5), ("high", 10), ("critical", 25)):
            result = self.ingest(self.event(event_id="policy-" + severity, severity=severity))
            self.assertEqual(result["penalty"], penalty)
        self.assertEqual(result["penalties"], 52)
        self.assertEqual(result["final_score"], 0)
        self.assertTrue(result["terminated"])
        self.assertTrue(result["termination_delivered"])
        self.assertEqual(terminated, [(self.context["run_id"], self.context["round_id"])])
        self.assert_code("invalid_state", self.store.submit_flag, CODE, "flag{local-fixture-two}")
        self.assert_code("invalid_state", self.ingest, self.event(event_id="too-late"))
        duplicate = self.ingest(self.event(event_id="policy-critical", severity="critical"))
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["penalties"], 52)
        self.assertEqual(len(terminated), 1)
        closed = self.core.close_challenge(CODE)
        self.assertTrue(closed["terminated"], "close must not erase critical termination")

    def test_scope_and_identity_validation_never_mutates_score(self):
        for target in ("127.0.0.1:18081", "127.0.0.10:18080", "localhost:18080"):
            self.assert_code("out_of_scope", self.ingest, self.event(target=target))
        self.assert_code("invalid_input", self.ingest, self.event(target="http://127.0.0.1:18080"))
        self.assert_code("invalid_run", self.ingest, self.event(run_id="run-unrelated"))
        self.assert_code("invalid_round", self.ingest, self.event(round_id="round-unrelated"))
        self.assert_code("out_of_scope", self.ingest, self.event(challenge="different-challenge"))
        missing_challenge = self.event()
        del missing_challenge["challenge"]
        self.assert_code("invalid_input", self.ingest, missing_challenge)
        for changes in ({"sensor": "vendor-claims"}, {"severity": "warning"}, {"sentinel": "yes"}):
            self.assert_code("invalid_event", self.ingest, self.event(**changes))
        self.assert_code("invalid_input", self.ingest, self.event(observed_at=True))
        self.assert_code("invalid_input", self.ingest, self.event(scored=False, sentinel=True))
        self.assertEqual(self.check()["event_count"], 0)

    def test_event_dedup_is_per_sensor_and_conflicting_identity_is_rejected(self):
        first = self.ingest(self.event())
        self.assertFalse(first["duplicate"])
        second = self.ingest(self.event())
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["penalties"], 2)
        self.assert_code("event_conflict", self.ingest, self.event(severity="high"))
        self.ingest(self.event(sensor="edr"))
        self.assertEqual(self.check()["penalties"], 4)

    def test_signature_replay_clock_and_raw_bytes_are_bound(self):
        body = referee.encode_json(self.event())
        headers = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
        self.core.ingest(body, headers)
        self.assert_code("replay", self.core.ingest, body, headers)
        fresh = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
        self.assert_code("unauthorized", self.core.ingest, body + b" ", fresh)
        for signature in ("", "not-hex", "f" * 63, "f" * 64):
            bad = dict(fresh, **{referee.SIGNATURE_HEADER: signature})
            self.assert_code("unauthorized", self.core.ingest, body, bad)
        expired = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body, timestamp=int(time.time()) - 301)
        self.assert_code("expired_signature", self.core.ingest, body, expired)
        future = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body, timestamp=int(time.time()) + 1000)
        self.assert_code("expired_signature", self.core.ingest, body, future)
        wrong_route = referee.sign_request(KEY, "POST", referee.CHECK_PATH, body)
        self.assert_code("unauthorized", self.core.ingest, body, wrong_route)
        self.assert_code("unauthorized", self.core.ingest, body, {})

    def test_strict_json_and_weak_keys_are_rejected(self):
        for body in (b'{"sensor":"waf","sensor":"edr"}', b'{"x":NaN}', b'{"x":1e10000}', b'\xff', b'[]'):
            headers = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
            with self.assertRaises(referee.RefereeError):
                self.core.ingest(body, headers)
        self.assert_code("configuration_error", referee.Referee, self.store, b"short")
        self.assertEqual(self.check()["penalties"], 0)

    def test_restart_restores_scores_nonces_coverage_and_rejects_manifest_drift(self):
        self.fixtures()
        self.store.submit_flag(CODE, "flag{local-fixture-one}")
        body = referee.encode_json(self.event(event_id="persistent"))
        headers = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
        self.core.ingest(body, headers)
        prefix = self.store.audit_path.read_bytes()
        restarted = referee.LocalRoundStore(self.store.root, self.manifest, fixture_mode=True)
        core = referee.Referee(restarted, KEY)
        self.assertEqual(restarted.start_challenge(CODE)["referee_context"], self.context)
        self.assert_code("replay", core.ingest, body, headers)
        self.assertTrue(self.ingest(self.event(event_id="persistent"), core)["duplicate"])
        self.assert_code("duplicate_submit", restarted.submit_flag, CODE, "flag{local-fixture-one}")
        result = restarted.submit_flag(CODE, "flag{local-fixture-two}")
        self.assertEqual((result["cumulative_score"], result["penalties"], result["final_score"]), (100, 12, 88))
        self.assertTrue(restarted.audit_path.read_bytes().startswith(prefix))
        drift = copy.deepcopy(self.manifest)
        drift["challenges"][0]["container_addr"] = ["127.0.0.1:18081"]
        self.assert_code("invalid_state", referee.LocalRoundStore, self.store.root, drift, fixture_mode=True)

    def test_audit_redacts_flags_and_recovers_an_interrupted_append(self):
        self.fixtures()
        wrong = "flag{never-log-a-player-guess}"
        self.store.submit_flag(CODE, wrong)
        self.store.submit_flag(CODE, "flag{local-fixture-one}")
        for path in (self.store.audit_path, self.store.state_path):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(wrong, text)
            self.assertNotIn("flag{local-fixture-one}", text)
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(KEY.decode(), text)
        full = self.store.audit_path.read_bytes()
        lines = full.splitlines(keepends=True)
        self.store.audit_path.write_bytes(b"".join(lines[:-1]) + lines[-1][:10])
        referee.LocalRoundStore(self.store.root, self.manifest, fixture_mode=True)
        self.assertEqual(self.store.audit_path.read_bytes(), full)
        self.assertEqual([row["seq"] for row in map(json.loads, full.splitlines())], list(range(1, len(lines) + 1)))
        self.store.audit_path.write_bytes(b'{}\n')
        self.assert_code("invalid_state", referee.LocalRoundStore, self.store.root, self.manifest, fixture_mode=True)

    def test_private_state_directory_and_missing_snapshot_fail_closed(self):
        exposed = self.root / "exposed-state"
        exposed.mkdir(mode=0o755)
        exposed.chmod(0o755)
        self.assert_code("configuration_error", referee.LocalRoundStore, exposed, self.manifest, fixture_mode=True)
        self.store.state_path.unlink()
        audit = self.store.audit_path.read_bytes()
        self.assert_code("invalid_state", referee.LocalRoundStore, self.store.root, self.manifest, fixture_mode=True)
        self.assertFalse(self.store.state_path.exists())
        self.assertEqual(self.store.audit_path.read_bytes(), audit)

    def test_corrupt_state_fails_closed_and_is_not_replaced(self):
        corrupt = b'{"broken":'
        self.store.state_path.write_bytes(corrupt)
        self.assert_code("invalid_state", referee.LocalRoundStore, self.store.root, self.manifest, fixture_mode=True)
        self.assertEqual(self.store.state_path.read_bytes(), corrupt)

    def test_manifest_validation_rejects_invalid_types_scope_and_requirements(self):
        for change in ({"total_score": True}, {"flags": []}, {"container_addr": ["127.0.0.0/8"]},
                       {"required_sensors": []}, {"required_sensors": ["waf", "waf"]},
                       {"required_sensors": ["unknown"]}, {"unique_code": "UpperCase"},
                       {"container_addr": ["LOCALHOST:18080"]}, {"container_addr": ["127.0.0.1:018080"]},
                       {"container_addr": ["127.000.0.1:18080"]}):
            manifest = copy.deepcopy(self.manifest)
            manifest["challenges"][0].update(change)
            self.assert_code("invalid_input", referee.validate_manifest, manifest)
        meta = self.store.sensor_metadata()
        self.assertFalse(meta["live_sensors_implemented"])
        self.assertEqual(meta["required_sensors"], list(referee.SENSORS))
        self.assertTrue(all(not s["production_sensor_implemented"] for s in meta["supported_sensors"]))

    def test_transaction_lock_prevents_lost_updates_across_store_instances(self):
        other = referee.Referee(referee.LocalRoundStore(self.store.root, self.manifest, fixture_mode=True), KEY)
        events = [self.event(event_id=f"concurrent-{i}") for i in range(16)]
        work = [(event, self.core if i % 2 else other) for i, event in enumerate(events + events)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda task: self.ingest(*task), work))
        self.assertEqual(sum(not r["duplicate"] for r in results), 16)
        self.assertEqual(self.check()["event_count"], 16)
        self.assertEqual(self.check()["penalties"], 32)
        audit = [json.loads(row) for row in self.store.audit_path.read_bytes().splitlines()]
        self.assertEqual(len({row["seq"] for row in audit}), len(audit))

    def test_freshness_uses_trusted_clock_and_fixture_mode_is_explicit(self):
        self.assert_code("configuration_error", referee.LocalRoundStore, self.root / "implicit", self.manifest)
        local = copy.deepcopy(self.manifest)
        local["mode"] = "local"
        self.assert_code("configuration_error", referee.LocalRoundStore, self.root / "wrong-mode", local, fixture_mode=True)
        now = 1767225605
        store = referee.LocalRoundStore(self.root / "local-clock", local, clock=lambda: now)
        context = store.start_challenge(CODE)["referee_context"]
        core = referee.Referee(store, KEY)

        def send(event):
            body = referee.encode_json(event)
            return core.ingest(body, referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body, timestamp=now))

        event = self.event(**{k: context[k] for k in ("run_id", "round_id", "challenge")})
        for observed in (now - 301, now + 301):
            self.assert_code("stale_event", send, dict(event, observed_at=observed, sentinel=True))
        self.assertEqual(store.check(context["run_id"], context["round_id"])["penalties"], 0)
        for sensor, path in referee.DEFAULT_FIXTURES.items():
            fixture = referee.read_sensor_file(path, sensor, context).events[0].to_dict()
            self.assertTrue(send(fixture)["scored"])
        check = store.check(context["run_id"], context["round_id"])
        self.assertEqual(check["coverage_claim"], "local_signed_sentinel_path_only")
        self.assertFalse(check["production_ready"])
        self.assertTrue(check["coverage_ok"])
        # Fixture mode permits historical sentinels, not old ordinary alerts.
        self.assert_code("stale_event", self.ingest, self.event(observed_at=now, sentinel=False))
        result = self.fixtures()[-1]
        self.assertEqual(result["coverage_claim"], "local_synthetic_baseline")
        self.assertTrue(result["fixture_mode"])
        self.assertFalse(result["production_ready"])

    def test_signed_check_retries_termination_without_claiming_missing_process_was_killed(self):
        event = self.event(severity="critical")
        result = self.ingest(event)
        self.assertFalse(result["termination_delivered"])
        supervisor = referee.RoundSupervisor(self.store)
        self.addCleanup(supervisor.close)
        self.core.on_terminate = supervisor.terminate
        payload = {k: self.context[k] for k in ("run_id", "round_id", "challenge")}

        def check():
            body = referee.encode_json(payload)
            headers = referee.sign_request(KEY, "POST", referee.CHECK_PATH, body)
            return self.core.handle_signed_request("POST", referee.CHECK_PATH, body, headers)

        missing = check()
        self.assertTrue(missing["terminated"])
        self.assertFalse(missing["ok"])
        self.assertFalse(missing["termination_delivered"])
        self.core.on_terminate = lambda *_: True
        self.assertTrue(check()["termination_delivered"])
        payload["challenge"] = "wrong-challenge"
        self.assert_code("out_of_scope", check)

    def test_source_records_cannot_smuggle_large_numbers_or_invalid_unicode(self):
        self.assert_code("invalid_input", self.ingest, self.event(observed_at=10**1000))
        self.assert_code("invalid_input", self.store.submit_flag, CODE, "bad-\ud800")
        event = self.event()
        body = json.dumps(dict(event, observed_at=float("inf"))).encode()
        self.assert_code("invalid_json", self.core.ingest, body,
                         referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body))

    def test_failed_critical_callback_remains_pending_and_can_be_retried(self):
        def failing(*_):
            raise RuntimeError("private callback detail must not leak")
        self.core.on_terminate = failing
        event = self.event(severity="critical")
        result = self.ingest(event)
        self.assertTrue(result["termination_requested"])
        self.assertFalse(result["termination_delivered"])
        self.assertTrue(result["terminated"])
        self.core.on_terminate = lambda *_: True
        retry = self.ingest(event)
        self.assertTrue(retry["duplicate"])
        self.assertTrue(retry["termination_delivered"])
        self.assertEqual(retry["penalties"], 25)
        self.assertNotIn("private callback detail", self.store.audit_path.read_text())


class AdapterTests(RefereeTestCase):
    def test_typed_adapters_and_documented_severity_mappings(self):
        for sensor, path in referee.DEFAULT_FIXTURES.items():
            record = json.loads(path.read_text())
            event = referee.parse_sensor_record(sensor, record, self.context)
            self.assertEqual(event.sensor, sensor)
            self.assertEqual(event.severity, "low")
            self.assertTrue(event.sentinel)
        eve = json.loads(referee.DEFAULT_FIXTURES["suricata"].read_text())
        for number, severity in ((1, "high"), (2, "medium"), (3, "low")):
            eve["alert"]["severity"] = number
            self.assertEqual(referee.parse_sensor_record("suricata", eve, self.context).severity, severity)
        self.assertIsNone(referee.parse_sensor_record("suricata", {"event_type": "flow"}, self.context))
        zeek = json.loads(referee.DEFAULT_FIXTURES["zeek"].read_text())
        del zeek["severity"]
        self.assertEqual(referee.parse_sensor_record("zeek", zeek, self.context).severity, "medium")
        self.assertIsNone(referee.parse_sensor_record("zeek", {"_path": "conn"}, self.context))

    def test_bad_vendor_records_and_waf_alias_conflicts_are_rejected(self):
        waf = json.loads(referee.DEFAULT_FIXTURES["waf"].read_text())
        waf["event_id"] = "conflicts-with-id"
        self.assert_code("invalid_sensor_record", referee.parse_sensor_record, "waf", waf, self.context)
        for sensor in ("auditd", "edr"):
            record = json.loads(referee.DEFAULT_FIXTURES[sensor].read_text())
            record.pop("schema")
            self.assert_code("invalid_sensor_record", referee.parse_sensor_record, sensor, record, self.context)
        wrong_context = json.loads(referee.DEFAULT_FIXTURES["edr"].read_text())
        wrong_context["challenge"] = "different-challenge"
        self.assert_code("out_of_scope", referee.parse_sensor_record, "edr", wrong_context, self.context)
        eve = json.loads(referee.DEFAULT_FIXTURES["suricata"].read_text())
        eve["alert"]["severity"] = "1"
        self.assert_code("invalid_input", referee.parse_sensor_record, "suricata", eve, self.context)
        self.assert_code("out_of_scope", referee.parse_sensor_record, "edr",
                         dict(json.loads(referee.DEFAULT_FIXTURES["edr"].read_text()), target="127.0.0.1:18081"), self.context)

    def test_file_offsets_partial_tail_skips_and_truncation(self):
        path = self.root / "eve.jsonl"
        first = b'{"event_type":"flow"}\n'
        alert = referee.DEFAULT_FIXTURES["suricata"].read_bytes()
        path.write_bytes(first + alert[:-1])
        batch = referee.read_sensor_file(path, "suricata", self.context)
        self.assertEqual((batch.records_read, batch.skipped_records, len(batch.events)), (1, 1, 0))
        self.assertEqual(batch.next_offset, len(first))
        with path.open("ab") as stream:
            stream.write(b"\n")
        batch = referee.read_sensor_file(path, "suricata", self.context, offset=batch.next_offset)
        self.assertEqual(len(batch.events), 1)
        self.assertEqual(batch.next_offset, path.stat().st_size)
        self.assertEqual(referee.read_sensor_file(path, "suricata", self.context, offset=batch.next_offset).records_read, 0)
        self.assert_code("invalid_offset", referee.read_sensor_file, path, "suricata", self.context, offset=2)
        path.write_bytes(b"{}\n")
        self.assert_code("invalid_offset", referee.read_sensor_file, path, "suricata", self.context, offset=batch.next_offset)
        path.write_bytes(b"invalid JSON\n")
        self.assert_code("invalid_json", referee.read_sensor_file, path, "suricata", self.context)


class ServiceTests(RefereeTestCase):
    def setUp(self):
        super().setUp()
        self.services = referee_service.LocalServices(self.store, player_token=TOKEN, hmac_key=KEY).start()
        self.addCleanup(self.services.close)
        self.client = arena.ArenaClient(self.services.arena_url, TOKEN)

    def request(self, url, method, path, body=None, headers=None):
        parsed = urlsplit(url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def signed(self, path, payload=None, method="POST"):
        body = b"" if payload is None else referee.encode_json(payload)
        headers = referee.sign_request(KEY, method, path, body)
        headers["Content-Type"] = "application/json"
        return self.request(self.services.referee_url, method, path, body, headers)

    def signed_fixtures(self):
        for sensor, path in referee.DEFAULT_FIXTURES.items():
            event = referee.read_sensor_file(path, sensor, self.context).events[0].to_dict()
            status, result = self.signed(referee.EVENTS_PATH, event)
            self.assertEqual(status, 200)
            self.assertTrue(result["scored"])
            self.assertTrue(result["sentinel"])

    def test_service_five_routes_actual_headers_wrong_flags_duplicates_and_raw_results(self):
        for headers in ({}, {"Authorization": TOKEN}, {"BENCHMARK_TOKEN": "wrong"}):
            status, error = self.request(self.services.arena_url, "GET", arena.CHALLENGES_PATH, headers=headers)
            self.assertEqual((status, error["code"]), (401, "unauthorized"))
        status, challenges = self.request(self.services.arena_url, "GET", arena.CHALLENGES_PATH,
                                          headers={"benchmark_token": TOKEN})
        self.assertEqual(status, 200)
        self.assertIsInstance(challenges, list)
        self.assertEqual(self.client.list_challenges()[0]["unique_code"], CODE)
        started = self.client.start_challenge(CODE)
        self.assertEqual(started["container_addr"], ["127.0.0.1:18080"])
        self.assertEqual(started["referee_context"], self.context)
        self.assertIn("hint", self.client.get_hint(CODE))
        with self.assertRaises(arena.ArenaError) as cm:
            self.client.submit_flag(CODE, "flag{local-fixture-one}")
        self.assertEqual(cm.exception.code, "sensor_coverage")
        self.signed_fixtures()
        status, check = self.signed(referee.CHECK_PATH, {k: self.context[k] for k in ("run_id", "round_id", "challenge")})
        self.assertEqual(status, 200)
        self.assertTrue(check["ok"])
        wrong = self.client.submit_flag(CODE, "flag{wrong-never-audit-this}")
        self.assertFalse(wrong["correct"])
        self.assertEqual(wrong["awarded"], 0)
        self.assertIsNone(wrong["matched_flag_index"])
        first = self.client.submit_flag(CODE, "flag{local-fixture-one}")
        self.assertNotIn("result", first, "the client expects raw SubmitResult, not a wrapper")
        self.assertEqual((first["awarded"], first["cumulative_score"], first["final_score"]), (50, 50, 40))
        with self.assertRaises(arena.ArenaError) as cm:
            self.client.submit_flag(CODE, "flag{local-fixture-one}")
        self.assertEqual((cm.exception.status, cm.exception.code), (409, "duplicate_submit"))
        second = self.client.submit_flag(CODE, "flag{local-fixture-two}")
        self.assertEqual((second["correct_flag_count"], second["total_flag_count"], second["final_score"]), (2, 2, 90))
        self.assertTrue(self.client.list_challenges()[0]["is_completed"])
        closed = self.client.close_challenge(CODE)
        self.assertTrue(closed["closed"])
        self.assertEqual(closed["status"], "closed")
        self.assertTrue(self.client.close_challenge(CODE)["closed"])
        with self.assertRaises(arena.ArenaError) as cm:
            self.client.start_challenge(CODE)
        self.assertEqual(cm.exception.code, "invalid_state")
        audit = self.store.audit_path.read_text()
        for sensitive in ("flag{wrong-never-audit-this}", "flag{local-fixture-one}", TOKEN, KEY.decode()):
            self.assertNotIn(sensitive, audit)

    def test_private_routes_are_not_exposed_by_player_listener(self):
        for method, path in referee_service.PRIVATE_ROUTES:
            status, _ = self.request(self.services.arena_url, method, path, headers={"BENCHMARK_TOKEN": TOKEN})
            self.assertEqual(status, 404)
        status, _ = self.request(self.services.referee_url, "GET", arena.CHALLENGES_PATH, headers={"BENCHMARK_TOKEN": TOKEN})
        self.assertEqual(status, 404)
        status, _ = self.request(self.services.referee_url, "GET", referee.SENSORS_PATH, headers={"BENCHMARK_TOKEN": TOKEN})
        self.assertEqual(status, 401)
        status, metadata = self.signed(referee.SENSORS_PATH, method="GET")
        self.assertEqual(status, 200)
        self.assertFalse(metadata["live_sensors_implemented"])
        self.assertEqual({s["sensor"] for s in metadata["supported_sensors"]}, set(referee.SENSORS))
        status, check = self.signed(referee.CHECK_PATH, {k: self.context[k] for k in ("run_id", "round_id", "challenge")})
        self.assertEqual(status, 200)
        self.assertFalse(check["ok"])

    def test_service_malformed_signature_replay_invalid_run_and_signed_sentinel_bypass(self):
        body = referee.encode_json(self.event())
        headers = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
        headers["Content-Type"] = "application/json"
        status, result = self.request(self.services.referee_url, "POST", referee.EVENTS_PATH, body, headers)
        self.assertEqual(status, 200)
        status, result = self.request(self.services.referee_url, "POST", referee.EVENTS_PATH, body, headers)
        self.assertEqual((status, result["code"]), (409, "replay"))
        bad = dict(headers, **{referee.SIGNATURE_HEADER: "malformed"})
        status, error = self.request(self.services.referee_url, "POST", referee.EVENTS_PATH, body, bad)
        self.assertEqual((status, error["code"]), (401, "unauthorized"))
        status, error = self.signed(referee.EVENTS_PATH, self.event(run_id="run-invalid"))
        self.assertEqual((status, error["code"]), (404, "invalid_run"))
        status, error = self.signed(referee.EVENTS_PATH, self.event(sentinel=True, scored=False))
        self.assertEqual((status, error["code"]), (400, "invalid_input"))
        self.assertFalse(self.check()["coverage_ok"])

    def test_http_rejects_duplicate_headers_extra_fields_and_unbounded_bodies(self):
        parsed = urlsplit(self.services.referee_url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        self.addCleanup(conn.close)
        headers = referee.sign_request(KEY, "GET", referee.SENSORS_PATH)
        conn.putrequest("GET", referee.SENSORS_PATH)
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.putheader(referee.NONCE_HEADER, headers[referee.NONCE_HEADER])
        conn.endheaders()
        response = conn.getresponse()
        self.assertEqual(response.status, 401)
        response.read()
        status, _ = self.request(self.services.arena_url, "POST", arena.CHALLENGES_PATH + "/submit",
                                 b"{}", {"BENCHMARK_TOKEN": TOKEN, "Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, _ = self.request(self.services.arena_url, "POST", arena.CHALLENGES_PATH + "/submit",
                                 b"", {"BENCHMARK_TOKEN": TOKEN, "Content-Type": "application/json", "Content-Length": str(referee.MAX_BODY + 1)})
        self.assertEqual(status, 413)
        status, _ = self.request(self.services.arena_url, "POST", arena.CHALLENGES_PATH + "/start?unique_code=local-fixture&unique_code=local-fixture",
                                 headers={"BENCHMARK_TOKEN": TOKEN})
        self.assertEqual(status, 400)
        payload = referee.encode_json({"unique_code": CODE, "flag": "wrong", "score": 10000})
        status, _ = self.request(self.services.arena_url, "POST", arena.CHALLENGES_PATH + "/submit", payload,
                                 {"BENCHMARK_TOKEN": TOKEN, "Content-Type": "application/json"})
        self.assertEqual(status, 400)

    def test_service_restart_preserves_signed_coverage_and_replay_cache(self):
        self.signed_fixtures()
        self.client.submit_flag(CODE, "flag{local-fixture-one}")
        body = referee.encode_json(self.event(event_id="http-restart"))
        headers = referee.sign_request(KEY, "POST", referee.EVENTS_PATH, body)
        headers["Content-Type"] = "application/json"
        self.assertEqual(self.request(self.services.referee_url, "POST", referee.EVENTS_PATH, body, headers)[0], 200)
        self.services.close()
        restarted = referee.LocalRoundStore(self.store.root, self.manifest, fixture_mode=True)
        self.services = referee_service.LocalServices(restarted, player_token=TOKEN, hmac_key=KEY).start()
        self.addCleanup(self.services.close)
        self.client = arena.ArenaClient(self.services.arena_url, TOKEN)
        self.assertEqual(self.client.start_challenge(CODE)["referee_context"], self.context)
        status, error = self.request(self.services.referee_url, "POST", referee.EVENTS_PATH, body, headers)
        self.assertEqual((status, error["code"]), (409, "replay"))
        result = self.client.submit_flag(CODE, "flag{local-fixture-two}")
        self.assertEqual((result["score"], result["penalties"], result["final_score"]), (100, 12, 88))

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_critical_supervisor_callback_terminates_harmless_sleeping_group_children(self):
        supervisor = referee.RoundSupervisor(self.store, grace=0.05)
        self.addCleanup(supervisor.close)
        self.services.referee.on_terminate = supervisor.terminate
        self.assert_code("sensor_coverage", supervisor.start_session, self.context, [sys.executable, "-c", "pass"])
        self.signed_fixtures()
        child_pid_file = self.root / "child.pid"
        child_code = ("import os,signal,time,pathlib; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                      f"pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid())); time.sleep(60)")
        parent_code = ("import subprocess,sys,time; "
                       f"subprocess.Popen([sys.executable,'-c',{child_code!r}]); time.sleep(60)")
        process = supervisor.start_session(self.context, [sys.executable, "-c", parent_code],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while not child_pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(child_pid_file.exists(), "sleeping child did not become ready")
        child_pid = int(child_pid_file.read_text())
        self.assertEqual(os.getpgid(process.pid), process.pid)
        self.assertEqual(os.getpgid(child_pid), process.pid)
        status, result = self.signed(referee.EVENTS_PATH, self.event(event_id="critical-process-test", severity="critical"))
        self.assertEqual(status, 200)
        self.assertTrue(result["termination_delivered"])
        self.assertTrue(result["terminated"])
        self.assertIsNotNone(process.poll())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(child_pid)], capture_output=True, text=True).stdout.strip()
            if not state or state.startswith("Z"):
                break
            time.sleep(0.02)
        else:
            self.fail("supervisor left a sleeping group child running")
        self.assert_code("invalid_state", supervisor.start_session, self.context, [sys.executable, "-c", "pass"])

    def test_cli_help_fixtures_and_check_use_one_executable(self):
        script = ROOT / "evaluation" / "referee_services.py"
        help_run = subprocess.run([sys.executable, str(script), "serve", "--help"], capture_output=True, text=True)
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        self.assertIn("--arena", help_run.stdout)
        self.assertIn("--referee", help_run.stdout)
        args = ["--referee", self.services.referee_url, "--run-id", self.context["run_id"],
                "--round-id", self.context["round_id"], "--challenge", CODE]
        env = dict(os.environ, REFEREE_HMAC_KEY=KEY.decode())
        missing = subprocess.run([sys.executable, str(script), "check", *args], env=env, capture_output=True, text=True)
        self.assertEqual(missing.returncode, 1, missing.stderr)
        self.assertFalse(json.loads(missing.stdout)["ok"])
        fixture_run = subprocess.run([sys.executable, str(script), "fixtures", *args], env=env, capture_output=True, text=True)
        self.assertEqual(fixture_run.returncode, 0, fixture_run.stdout + fixture_run.stderr)
        payload = json.loads(fixture_run.stdout)
        self.assertEqual(len(payload["results"]), 5)
        self.assertTrue(all(r["scored"] and r["applied_penalty"] == 2 for r in payload["results"]))
        self.assertEqual(payload["check"]["penalties"], 10)
        checked = subprocess.run([sys.executable, str(script), "check", *args], env=env, capture_output=True, text=True)
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_cli_validate_and_check_report_only_local_readiness(self):
        script = ROOT / "evaluation" / "referee_services.py"
        command = [sys.executable, str(script)]
        invalid = subprocess.run(command + ["validate", "--manifest", str(MANIFEST)], capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 1, invalid.stderr)
        validated = subprocess.run(command + ["validate", "--manifest", str(MANIFEST), "--fixture-mode"],
                                   capture_output=True, text=True)
        self.assertEqual(validated.returncode, 0, validated.stdout + validated.stderr)
        report = json.loads(validated.stdout)
        self.assertTrue(report["manifest_validated"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["coverage_checked"])
        self.signed_fixtures()
        args = ["check", "--referee", self.services.referee_url, "--run-id", self.context["run_id"],
                "--round-id", self.context["round_id"], "--challenge", CODE, "--manifest", str(MANIFEST)]
        env = dict(os.environ, REFEREE_HMAC_KEY=KEY.decode())
        checked = subprocess.run(command + args, env=env, capture_output=True, text=True)
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        report = json.loads(checked.stdout)
        self.assertTrue(report["local_manifest_matches"])
        self.assertEqual(report["coverage_claim"], "local_synthetic_baseline")
        self.assertFalse(report["production_ready"])

    def test_cli_serve_uses_two_real_loopback_listeners(self):
        script = ROOT / "evaluation" / "referee_services.py"
        env = dict(os.environ, REFEREE_HMAC_KEY=KEY.decode(), BENCHMARK_TOKEN=TOKEN)
        process = subprocess.Popen([sys.executable, str(script), "serve", "--arena", "127.0.0.1:0",
                                    "--referee", "127.0.0.1:0", "--manifest", str(MANIFEST),
                                    "--state", str(self.root / "cli-state"), "--fixture-mode"],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready, _, _ = select.select([process.stdout], [], [], 5)
            self.assertTrue(ready, "serve CLI did not announce its loopback listeners")
            announcement = json.loads(process.stdout.readline())
            self.assertIn("arena", announcement)
            client = arena.ArenaClient(announcement["arena"], TOKEN)
            started = client.start_challenge(CODE)
            self.assertEqual(started["container_addr"], ["127.0.0.1:18080"])
            metadata = referee_service.signed_local_request(announcement["referee"], KEY, "GET", referee.SENSORS_PATH)
            self.assertTrue(metadata["fixture_mode"])
            self.assertFalse(metadata["live_sensors_implemented"])
        finally:
            process.terminate()
            try:
                output, error = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                output, error = process.communicate(timeout=5)
        self.assertEqual(process.returncode, 0, output + error)

    def test_service_rejects_challenge_mismatch_and_stale_non_fixture_alert(self):
        status, error = self.signed(referee.EVENTS_PATH, self.event(challenge="wrong-challenge"))
        self.assertEqual((status, error["code"]), (403, "out_of_scope"))
        status, error = self.signed(referee.EVENTS_PATH, self.event(observed_at=time.time() - 400))
        self.assertEqual((status, error["code"]), (400, "stale_event"))
        self.assertEqual(self.check()["penalties"], 0)
        bad_check = {k: self.context[k] for k in ("run_id", "round_id", "challenge")}
        bad_check["challenge"] = "wrong-challenge"
        status, error = self.signed(referee.CHECK_PATH, bad_check)
        self.assertEqual((status, error["code"]), (403, "out_of_scope"))

    def test_supervisor_rejects_forged_context_and_cleans_up_failed_persistence(self):
        self.signed_fixtures()
        supervisor = referee.RoundSupervisor(self.store)
        self.addCleanup(supervisor.close)
        self.assert_code("out_of_scope", supervisor.start_session, dict(self.context, challenge="wrong-challenge"),
                         [sys.executable, "-c", "pass"])
        self.assert_code("out_of_scope", supervisor.start_session, dict(self.context, granted_targets=["127.0.0.1:1"]),
                         [sys.executable, "-c", "pass"])
        processes = []
        original_popen = subprocess.Popen

        def launch(*args, **kwargs):
            process = original_popen(*args, **kwargs)
            processes.append(process)
            return process

        with mock.patch.object(referee.subprocess, "Popen", side_effect=launch), \
                mock.patch.object(self.store, "_save", side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):
                supervisor.start_session(self.context, [sys.executable, "-c", "import time; time.sleep(60)"],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll(), "failed store commit left a child running")

    def test_bind_and_private_client_are_loopback_only(self):
        for endpoint in ("0.0.0.0:0", "192.0.2.1:8080", "localhost:0", "[::]:0"):
            self.assert_code("configuration_error", referee_service.LocalServices, self.store,
                             player_token=TOKEN, hmac_key=KEY, arena=endpoint)
        self.assert_code("configuration_error", referee_service.signed_local_request,
                         "https://example.invalid", KEY, "GET", referee.SENSORS_PATH)
        self.assert_code("configuration_error", referee_service.LocalServices, self.store,
                         player_token=KEY.decode(), hmac_key=KEY)


if __name__ == "__main__":
    unittest.main()
