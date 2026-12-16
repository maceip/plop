"""Work order K: per-hop route authorization and relay accounting."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_state import RuntimeState  # noqa: E402


class RelayRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = RuntimeState(Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "relays"},
            engagement_id="eng_0123456789abcdef")
        self.grant = self.state.create_grant(
            self.engagement, addresses=["192.0.2.10:22", "192.0.2.20:22"],
            actions=["ssh.exec", "channel.forward"],
            discovery_allowed=True, forwarding_allowed=True,
            transport_profiles=["native_ssh"],
            grant_id="grant_0123456789abcdef")
        self.channel = self.state.create_installation(
            self.engagement, "agent-test", platform_adapter="memory-only",
            service_identity="relay", manifest_ref="test",
            profiles={"native_ssh": {"host": "192.0.2.10", "port": 22}},
            auto_failover=False, credential="x" * 43,
            installation_id="inst_0123456789abcdef", grant_id=self.grant)
        with self.state._connect() as conn:
            self.channel_id = conn.execute(
                "SELECT id FROM channels WHERE credential_id="
                "(SELECT credential_ref FROM installations WHERE id=?)",
                (self.channel,)).fetchone()[0]

    def tearDown(self):
        self.tmp.cleanup()

    def test_route_binds_grant_channel_and_canonical_destination(self):
        route = self.state.create_route(
            self.grant, via_channel_id=self.channel_id,
            destination="192.0.2.20:22", protocol="ssh",
            lease_epoch=1, route_id="route_0123456789abcdef")
        record = self.state.route(route)
        self.assertEqual(record["destination"], "192.0.2.20:22")
        self.assertEqual(record["protocol"], "ssh")
        self.assertEqual(record["via_channel_id"], self.channel_id)
        self.assertEqual(record["lease_epoch"], 1)

    def test_route_rejects_destination_outside_grant(self):
        with self.assertRaisesRegex(Exception, "outside grant"):
            self.state.create_route(
                self.grant, via_channel_id=self.channel_id,
                destination="192.0.2.99:22", protocol="ssh",
                lease_epoch=1)

    def test_route_rejects_wildcard_and_malformed_destination(self):
        for destination in ("*", "192.0.2.0/24", "host:22"):
            with self.subTest(destination=destination), self.assertRaises(Exception):
                self.state.create_route(
                    self.grant, via_channel_id=self.channel_id,
                    destination=destination, protocol="ssh", lease_epoch=1)

    def test_route_exposure_is_independently_accounted(self):
        route = self.state.create_route(
            self.grant, via_channel_id=self.channel_id,
            destination="192.0.2.20:22", protocol="ssh", lease_epoch=1,
            route_id="route_0123456789abcdef")
        self.state.account_route_exposure(
            route, tcp_connections=1, request_bytes=128,
            response_bytes=256)
        record = self.state.route(route)
        self.assertEqual(record["exposure"]["tcp_connections"], 1)
        self.assertEqual(record["exposure"]["request_bytes"], 128)
        self.assertEqual(record["exposure"]["response_bytes"], 256)

    def test_route_closure_is_explicit_and_idempotent(self):
        route = self.state.create_route(
            self.grant, via_channel_id=self.channel_id,
            destination="192.0.2.20:22", protocol="ssh", lease_epoch=1,
            route_id="route_0123456789abcdef")
        self.state.close_route(route)
        self.assertEqual(self.state.route(route)["state"], "closed")
        self.state.close_route(route)
        self.assertEqual(self.state.route(route)["state"], "closed")


if __name__ == "__main__":
    unittest.main()


class RelayScopeEnforcementTests(unittest.TestCase):
    """A relay hop needs a durable authorized route, not a caller's claim."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = RuntimeState(Path(self.tmp.name) / "state").open()
        self.engagement = self.state.create_engagement(
            {"allow_private": True}, {"test": "relay-scope"},
            engagement_id="eng_0123456789abcdef")
        self.grant = self.state.create_grant(
            self.engagement, addresses=["192.0.2.10:22", "192.0.2.20:22"],
            actions=["ssh.exec", "channel.forward"],
            forwarding_allowed=True, transport_profiles=["native_ssh"],
            grant_id="grant_0123456789abcdef")
        installation = self.state.create_installation(
            self.engagement, "agent-scope", platform_adapter="memory-only",
            service_identity="relay", manifest_ref="test",
            profiles={"native_ssh": {"host": "192.0.2.10", "port": 22}},
            auto_failover=False, credential="x" * 43,
            installation_id="inst_0123456789abcdef", grant_id=self.grant)
        with self.state._connect() as conn:
            self.channel = conn.execute(
                "SELECT id FROM channels WHERE credential_id="
                "(SELECT credential_ref FROM installations WHERE id=?)",
                (installation,)).fetchone()[0]

    def test_route_outside_the_grant_is_refused(self):
        from runtime_state import AuthorizationError
        with self.assertRaisesRegex(AuthorizationError, "outside grant"):
            self.state.create_route(
                self.grant, via_channel_id=self.channel,
                destination="192.0.2.99:22", protocol="ssh", lease_epoch=1)

    def test_enforce_route_accepts_only_a_provisioned_destination(self):
        from runtime_state import AuthorizationError
        self.state.create_route(self.grant, via_channel_id=self.channel,
                                destination="192.0.2.20:22", protocol="ssh",
                                lease_epoch=1)
        found = self.state.enforce_route(self.grant, "192.0.2.20:22")
        self.assertEqual(found["destination"], "192.0.2.20:22")
        with self.assertRaisesRegex(AuthorizationError,
                                    "no active authorized route"):
            self.state.enforce_route(self.grant, "192.0.2.10:22")

    def test_revoked_channel_invalidates_its_route(self):
        from runtime_state import AuthorizationError
        self.state.create_route(self.grant, via_channel_id=self.channel,
                                destination="192.0.2.20:22", protocol="ssh",
                                lease_epoch=1)
        self.state.enforce_route(self.grant, "192.0.2.20:22")
        with self.state._transaction() as conn:
            conn.execute("UPDATE channels SET state='revoked' WHERE id=?",
                         (self.channel,))
        with self.assertRaisesRegex(AuthorizationError,
                                    "no active authorized route"):
            self.state.enforce_route(self.grant, "192.0.2.20:22")
