"""Offline checks for the packaged prototype (no running HA needed)."""
import ast
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = ROOT / "custom_components" / "debian_health"


class BundleTests(unittest.TestCase):
    def test_manifest_and_translations(self):
        manifest = json.loads((INTEGRATION / "manifest.json").read_text())
        strings = json.loads((INTEGRATION / "translations" / "en.json").read_text())
        self.assertEqual(manifest["domain"], "debian_health")
        self.assertEqual(manifest["name"], "Debian Sentinel")
        self.assertEqual(manifest["documentation"], "https://github.com/purierca/ha-debian-sentinel#readme")
        self.assertTrue(manifest["categories"])
        self.assertIn("@purierca", manifest["codeowners"])
        self.assertTrue(manifest["config_flow"])
        self.assertIn("verify", strings["config"]["step"])

    def test_collector_json(self):
        result = subprocess.run(
            [sys.executable, str(INTEGRATION / "collector.py")],
            capture_output=True, text=True, timeout=55, check=True,
        )
        obj = json.loads(result.stdout)
        self.assertIn(obj["status"], {"Healthy", "Warning", "Critical", "Incomplete"})
        self.assertIsInstance(obj["report"], str)
        self.assertIsInstance(obj["prompt"], str)
        self.assertIsInstance(obj["metrics"], dict)
        attr_bytes = len(json.dumps({k: obj.get(k) for k in (
            "report", "prompt", "metrics", "checked_at", "version", "check_count",
            "issue_count", "critical_count", "warning_count", "unknown_count",
        )}).encode())
        self.assertLess(attr_bytes, 16384)

    def test_collector_remains_valid_with_untrusted_mount(self):
        src = (INTEGRATION / "collector.py").read_text()
        example = "/mnt/data'\\n__import__('os').system('false')"
        code = src.replace('DATA_MOUNT = ""', f"DATA_MOUNT = {example!r}", 1)
        code = code.replace("EXPECT_DOCKER = True", "EXPECT_DOCKER = False", 1)
        code = code.replace("EXPECT_TAILSCALE = True", "EXPECT_TAILSCALE = False", 1)
        ast.parse(code)
        self.assertIn("DATA_MOUNT =", code)

    def test_all_python_syntax(self):
        for path in INTEGRATION.glob("*.py"):
            with self.subTest(path=path.name):
                ast.parse(path.read_text())

    def test_card_and_badge_included(self):
        ui = (INTEGRATION / "frontend" / "debian-health-ui.js").read_text()
        self.assertIn("debian-health-card", ui)
        self.assertIn("debian-health-badge", ui)
        self.assertIn("navigator.clipboard.writeText", ui)

    def test_ssh_known_hosts_is_text_and_pinned(self):
        source = (INTEGRATION / "ssh_client.py").read_text()
        self.assertIn("asyncssh.import_known_hosts", source)
        self.assertNotIn("\".encode(\"utf-8\")", source)

    def test_marketplace_structure(self):
        hacs = json.loads((ROOT / "hacs.json").read_text())
        self.assertEqual(hacs["name"], "Debian Sentinel")
        self.assertTrue((INTEGRATION / "brand" / "icon.png").is_file())
        self.assertTrue((ROOT / ".github" / "workflows" / "validate.yml").is_file())
        self.assertTrue((ROOT / "LICENSE").is_file())

if __name__ == "__main__":
    unittest.main()
