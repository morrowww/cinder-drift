import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cinder_drift import (
    build_baseline,
    compare_against_baseline,
    verify_manifest_signature,
)


class TestCinderDrift(unittest.TestCase):
    def test_clean_baseline_passes_with_hmac(self) -> None:
        key = b"obsidian-hmac-secret"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "config.toml"
            f.write_text("strict = true\n", encoding="utf-8")
            os.chmod(f, 0o600)

            manifest = build_baseline(root, signing_key=key)
            self.assertTrue(verify_manifest_signature(manifest, key))
            report = compare_against_baseline(root, manifest, signing_key=key)
            self.assertEqual(report.status, "CLEAN")
            self.assertEqual(report.integrity_score, 100)
            self.assertTrue(report.manifest_signature_valid)
            self.assertEqual(report.events, [])

    def test_detects_content_permission_added_deleted_drift(self) -> None:
        key = b"drift-key"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "sshd_config"
            b = root / "helper.sh"
            c = root / "policy.conf"
            a.write_text("PermitRootLogin no\n", encoding="utf-8")
            b.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            c.write_text("enforce=1\n", encoding="utf-8")
            os.chmod(a, 0o600)
            os.chmod(b, 0o750)
            os.chmod(c, 0o640)

            manifest = build_baseline(root, signing_key=key)

            # Mutate state
            a.write_text("PermitRootLogin yes\n", encoding="utf-8")
            os.chmod(b, 0o777)   # world-writable escalation
            c.unlink()
            (root / "rogue.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            report = compare_against_baseline(root, manifest, signing_key=key)
            types = {e.event_type for e in report.events}
            self.assertEqual(report.status, "COMPROMISED")
            self.assertIn("CONTENT_MODIFIED", types)
            self.assertIn("PERMISSION_ESCALATION", types)
            self.assertIn("DELETED", types)
            self.assertIn("ADDED", types)

    def test_detects_manifest_tampering(self) -> None:
        key = b"seal-key"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.cfg").write_text("v=1\n", encoding="utf-8")
            manifest = build_baseline(root, signing_key=key)

            # Forge a hash in the manifest without knowing the HMAC key
            manifest["files"]["app.cfg"]["sha256"] = "0" * 64
            self.assertFalse(verify_manifest_signature(manifest, key))

            report = compare_against_baseline(root, manifest, signing_key=key)
            self.assertFalse(report.manifest_signature_valid)
            self.assertEqual(report.status, "COMPROMISED")
            self.assertTrue(any(e.event_type == "MANIFEST_TAMPERED" for e in report.events))

    def test_cli_demo_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "cinder_drift.py"), "--demo", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "COMPROMISED")
        self.assertTrue(payload["manifest_signature_valid"])
        self.assertGreaterEqual(len(payload["events"]), 4)


if __name__ == "__main__":
    unittest.main()
