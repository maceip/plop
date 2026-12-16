"""Work order N: Windows WinRM adapter and explicit support claims."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_state import RuntimeState  # noqa: E402
from runtime_winrm import (  # noqa: E402
    WinRMAdapter, WinRMCredential, capability,
)


class WindowsCapabilityTests(unittest.TestCase):
    def test_capability_is_unverified_without_real_endpoint(self):
        result = capability()
        self.assertEqual(result["platform"], "windows")
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["operations"], [])
        self.assertEqual(result["certificate_verification"], "required")

    def test_verified_capability_needs_endpoint_and_evidence(self):
        with self.assertRaises(Exception):
            capability(verified=True)
        result = capability(
            verified=True, endpoint="https://win.example:5986/wsman",
            evidence="evaluation/windows/summary.json")
        self.assertEqual(result["status"], "working")
        self.assertIn("exec", result["operations"])

    def test_adapter_requires_explicit_credentials_and_ca(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = RuntimeState(Path(tmp) / "state").open()
            adapter = WinRMAdapter(state)
            self.assertIsNone(adapter.credential)
            with self.assertRaises(Exception):
                adapter._context()

    def test_basic_credential_is_not_rendered_into_evidence(self):
        credential = WinRMCredential("user", "secret")
        self.assertTrue(credential.basic_header().startswith("Basic "))
        self.assertNotIn("secret", credential.basic_header())


if __name__ == "__main__":
    unittest.main()
