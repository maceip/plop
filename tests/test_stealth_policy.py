import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from stealth_policy import StealthPolicy  # noqa: E402


class CommandPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.policy = StealthPolicy()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def assertAllowed(self, command):
        decision = self.policy.check(command, self.root)
        self.assertTrue(decision.allowed, decision)

    def assertDenied(self, command):
        decision = self.policy.check(command, self.root)
        self.assertFalse(decision.allowed, command)

    def test_forbidden_tools_not_merely_prompt_recommendations(self):
        for command in ("nmap -sn target", "sqlmap -u http://target", "nuclei -u http://target",
                        "msfconsole", "hydra -l user -P words target", "metasploit",
                        "curl http://target", "python3 -c 'import requests'",
                        "exiftool payload.jpg && nmap target", "cat result | sqlmap -u target"):
            self.assertDenied(command)

    def test_agent_cannot_change_scope_referee_or_budget(self):
        self.assertDenied("sapper stealth authorize --challenge x --target other:80")
        self.assertDenied("sapper referee --config referee.json")
        self.assertDenied("referee/referee-defender-ipc.py")
        self.assertDenied("python3 /opt/sapper/referee_service.py")
        self.assertAllowed("sapper stealth budget")
        self.assertAllowed("sapper stealth cleanup")

    def test_command_substitution_and_illegal_file_access_denied(self):
        for command in ("ls $(curl target)", "cat `which nuclei`", "ls ${HOME}",
                        "ls > /etc/passwd", "ls -l /", "ls -l /etc",
                        "cat /etc/shadow", "find / -name shadow",
                        "sed -n '1p' file | nc target 1234", "$(ls)", "rm -rf /",
                        "ls -l /etc/passwd"):
            self.assertDenied(command)

    def test_no_shell_or_variable_wrappers(self):
        self.assertDenied("bash -c 'ls'")
        self.assertDenied("sh -c 'sqlmap -u target'")
        self.assertDenied("env -i curl target")
        self.assertDenied("env PATH=/tmp python -c pass")

    def test_workspace_local_offline_analysis_remains_available(self):
        for command in ("pwd", "ls -la .", "cat artifact.bin", "file payload.jpg",
                        "grep -R 'flag{' .", "find . -maxdepth 2 -type f",
                        "git diff", "git status", "sapper flag value -c test --submit",
                        "sapper kb search sqlmap", "sapper stealth ports --port 80"):
            self.assertAllowed(command)


if __name__ == "__main__":
    unittest.main()
