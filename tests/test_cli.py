"""Unit tests for onitok-cli."""

from __future__ import annotations

import json
import stat
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from onitok_cli.cli import main

DiskUsage = namedtuple("DiskUsage", "total used free")


class CliTests(unittest.TestCase):
    def test_init_rejects_mdns_local_and_creates_0600_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc_bad = main(["init", "--dir", tmp, "--domain", "onitok.local", "--tenant", "acme"])
            self.assertEqual(rc_bad, 2)

            rc_ok = main(["init", "--dir", tmp, "--domain", "onitok.internal", "--tenant", "acme", "--port", "8443"])
            self.assertEqual(rc_ok, 0)
            env_path = Path(tmp) / ".env"
            self.assertTrue(env_path.is_file())
            self.assertEqual(stat.S_IMODE(env_path.stat().st_mode), 0o600)
            text = env_path.read_text(encoding="utf-8")
            self.assertIn("ONITOK_DOMAIN=onitok.internal", text)
            self.assertIn("INGRESS_HTTPS_PORT=8443", text)
            self.assertNotIn("change-me-in-production", text)

    def test_doctor_validates_files_limits_disk_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "compose.yml").write_text("name: test\nservices:\n  app:\n    mem_limit: 256m\n    pids_limit: 128\n", encoding="utf-8")
            (root / "config").mkdir()
            for name in ("Caddyfile", "personauth.config.php", "lockerless.config.php"):
                (root / "config" / name).write_text("ok", encoding="utf-8")
            (root / "hostguard").mkdir()
            (root / "hostguard" / "onitok-local-box.hostguard.json").write_text(
                json.dumps({"schema": "wellmanifest.hostguard/policy/v1", "id": "onitok.test", "thresholds": {"storagePercent": 90}}),
                encoding="utf-8",
            )
            self.assertEqual(main(["init", "--dir", tmp, "--domain", "onitok.internal", "--tenant", "acme"]), 0)
            with mock.patch("onitok_cli.cli.shutil.disk_usage", return_value=DiskUsage(100 * 1024**3, 20 * 1024**3, 80 * 1024**3)):
                self.assertEqual(main(["doctor", "--dir", tmp, "--json"]), 0)

    def test_doctor_detects_missing_compose_limits_and_low_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "compose.yml").write_text("name: test\nservices:\n  app:\n    image: caddy\n", encoding="utf-8")
            (root / "config").mkdir()
            for name in ("Caddyfile", "personauth.config.php", "lockerless.config.php"):
                (root / "config" / name).write_text("ok", encoding="utf-8")
            self.assertEqual(main(["init", "--dir", tmp, "--domain", "onitok.internal", "--tenant", "acme"]), 0)
            with mock.patch("onitok_cli.cli.shutil.disk_usage", return_value=DiskUsage(100 * 1024**3, 98 * 1024**3, 2 * 1024**3)):
                self.assertEqual(main(["doctor", "--dir", tmp, "--min-disk-gb", "5", "--json"]), 1)

    def test_hostguard_check_validates_policy_and_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "compose.yml").write_text("name: test\nservices:\n  app:\n    mem_limit: 256m\n    pids_limit: 128\n", encoding="utf-8")
            (root / "hostguard").mkdir()
            (root / "hostguard" / "onitok-local-box.hostguard.json").write_text(
                json.dumps({"schema": "wellmanifest.hostguard/policy/v1", "id": "onitok.test", "thresholds": {"storagePercent": 90, "ramPercent": 99, "swapPercent": 99}}),
                encoding="utf-8",
            )
            with mock.patch("onitok_cli.cli.shutil.disk_usage", return_value=DiskUsage(100 * 1024**3, 20 * 1024**3, 80 * 1024**3)), \
                 mock.patch("onitok_cli.cli._read_proc_mem_signals", return_value={"ramPercent": 20.0, "swapPercent": 10.0, "commitPercent": 30.0, "memoryPressureFull": 0.0, "ioPressureFull": 0.0}):
                self.assertEqual(main(["hostguard", "check", "--dir", tmp, "--json"]), 0)

            (root / "hostguard" / "onitok-local-box.hostguard.json").write_text(json.dumps({"schema": "bad"}), encoding="utf-8")
            with mock.patch("onitok_cli.cli.shutil.disk_usage", return_value=DiskUsage(100 * 1024**3, 20 * 1024**3, 80 * 1024**3)):
                self.assertEqual(main(["hostguard", "check", "--dir", tmp, "--json"]), 1)

    def test_tenant_scope_validation_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp) / "tenants.json"
            self.assertEqual(
                main(["tenant", "add", "--file", str(reg), "--slug", "acme", "--name", "Acme", "--scope", "invalid://bad"]),
                2,
            )
            self.assertEqual(
                main(["tenant", "add", "--file", str(reg), "--slug", "acme", "--name", "Acme", "--scope", "scope://onitok/acme/prod"]),
                0,
            )
            data = json.loads(reg.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["scope"], "scope://onitok/acme/prod")

    def test_cert_export_writes_cross_os_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca_src = Path(tmp) / "ca.crt"
            ca_src.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
            out_dir = Path(tmp) / "out"
            rc = main(["cert", "export", "--out", str(out_dir), "--ca-file", str(ca_src)])
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "onitok-root-ca.crt").is_file())
            self.assertTrue((out_dir / "install-windows-gpo.txt").is_file())
            self.assertTrue((out_dir / "install-macos.sh").is_file())
            self.assertTrue((out_dir / "install-linux.sh").is_file())
            self.assertTrue((out_dir / "install-ios-android.txt").is_file())

    def test_data_gateway_line_supported_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main(["init", "--dir", tmp, "--domain", "onitok.internal", "--tenant", "acme"])
            env_path = Path(tmp) / ".env"
            self.assertEqual(main(["line", "config.read: env {}", "--env", str(env_path)]), 0)
            self.assertEqual(main(["line", "unknown.op: target {}", "--env", str(env_path)]), 2)


if __name__ == "__main__":
    unittest.main()
