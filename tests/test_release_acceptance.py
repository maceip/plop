"""O acceptance evaluator must be driven by real evidence files."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from evaluation import release_acceptance  # noqa: E402


class AcceptanceTests(unittest.TestCase):
    def test_real_lab_evidence_satisfies_matrix(self):
        linux = json.loads(
            (ROOT / "evaluation" / "linux-vm" / "summary.json").read_text())
        two_hop = json.loads(
            (ROOT / "evaluation" / "linux-vm-2hop" / "summary.json").read_text())
        result = release_acceptance.evaluate(
            linux_summary=linux, two_hop_summary=two_hop,
            relay_route_tests=True)
        self.assertEqual(result["status"], "passed")
        self.assertTrue(all(
            item["functional_result"] == "passed"
            for item in result["matrix"]))
        self.assertTrue(result["positive_controls"]["linux_reboot"])
        self.assertTrue(result["positive_controls"]["two_hop_identity"])
        self.assertIn("Windows remains unverified",
                      " ".join(result["limitations"]))

    def test_missing_positive_control_fails_matrix(self):
        result = release_acceptance.evaluate(
            linux_summary={"observations": []},
            two_hop_summary={"observations": []},
            relay_route_tests=True)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(
            result["positive_controls"]["linux_transfer_hash"])


if __name__ == "__main__":
    unittest.main()
