"""Unit tests for onitok-cli."""

from __future__ import annotations

import json
import stat
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from contextlib import redirect_stdout
import io
from unittest import mock

from onitok_cli.cli import main
from onitok_cli.discover import (
    build_tellmesh_payload,
    parse_arp_table,
    probe_pairing_endpoint,
    send_tellmesh_notify,
)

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

    def test_discover_parses_arp_filters_virtual_and_deduplicates_seen(self) -> None:
        arp_sample = "\n".join(
            [
                "IP address       HW type     Flags       HW address            Mask     Device",
                "10.240.0.21      0x1         0x2         4e:76:c2:82:b7:65     *        br-abc",
                "192.168.188.95   0x1         0x2         aa:bb:cc:dd:ee:01     *        enp90s0",
                "192.168.188.99   0x1         0x0         00:00:00:00:00:00     *        enp90s0",
                "192.168.188.95   0x1         0x2         aa:bb:cc:dd:ee:01     *        wlp89s0",
                "8.8.8.8          0x1         0x2         aa:bb:cc:dd:ee:02     *        enp90s0",
            ]
        )
        devices = parse_arp_table(arp_sample)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ip"], "192.168.188.95")
        self.assertEqual(devices[0]["mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(len(parse_arp_table(arp_sample, include_docker=True)), 2)

        with tempfile.TemporaryDirectory() as tmp:
            arp_file = Path(tmp) / "arp"
            arp_file.write_text(arp_sample, encoding="utf-8")
            state_file = Path(tmp) / "seen.json"
            pairing = {"url": "http://192.168.188.95/", "http_status": 200, "kind": "heyesp-personauth", "title": "HeyESP"}
            with mock.patch("onitok_cli.discover.probe_pairing_endpoint", return_value=pairing):
                buf1 = io.StringIO()
                with redirect_stdout(buf1):
                    rc1 = main([
                        "discover", "--arp-file", str(arp_file), "--state-file", str(state_file),
                        "--no-mdns", "--probe-http", "--notify-tellmesh", "--dry-run", "--json",
                    ])
                self.assertEqual(rc1, 0)
                out1 = json.loads(buf1.getvalue())
                self.assertEqual(out1["new_devices"], ["aa:bb:cc:dd:ee:01"])
                self.assertEqual(len(out1["notifications"]), 1)
                self.assertNotIn("url", out1["notifications"][0]["payload"])
                self.assertIn("http://192.168.188.95/", out1["notifications"][0]["payload"]["body"])
                self.assertFalse(state_file.exists())

                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = main([
                        "discover", "--arp-file", str(arp_file), "--state-file", str(state_file),
                        "--no-mdns", "--probe-http", "--json",
                    ])
                self.assertEqual(rc2, 0)
                self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
                self.assertEqual(json.loads(buf2.getvalue())["new_devices"], ["aa:bb:cc:dd:ee:01"])

                buf3 = io.StringIO()
                with redirect_stdout(buf3):
                    rc3 = main([
                        "discover", "--arp-file", str(arp_file), "--state-file", str(state_file),
                        "--no-mdns", "--probe-http", "--json",
                    ])
                self.assertEqual(rc3, 0)
                self.assertEqual(json.loads(buf3.getvalue())["new_devices"], [])

    def test_discover_probe_and_tellmesh_notify_fail_closed(self) -> None:
        self.assertIsNone(probe_pairing_endpoint("8.8.8.8"))

        class _FakeResp:
            status = 200
            headers = {"Content-Type": "text/html"}

            def __init__(self, body: bytes) -> None:
                self._body = body

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        info = probe_pairing_endpoint(
            "192.168.188.95",
            opener=lambda _req, timeout=1.5: _FakeResp(b"<title>HeyESP</title><button>Zaloguj PA</button>"),
        )
        self.assertIsNotNone(info)
        self.assertEqual(info["kind"], "heyesp")

        with self.assertRaises(ValueError):
            send_tellmesh_notify("bad_token", {"title": "x"})
        with self.assertRaises(ValueError):
            send_tellmesh_notify("hsc_validtoken123", {"title": "x"}, endpoint="http://tellmesh.com/gw/v1/notify")
        with self.assertRaises(ValueError):
            send_tellmesh_notify("hsc_validtoken123", {"title": "x", "url": "http://192.168.188.95/"})

        captured: dict[str, object] = {}

        def _fake_open(req: object, timeout: float = 10.0) -> _FakeResp:
            captured["auth"] = req.get_header("Authorization")  # type: ignore[attr-defined]
            captured["body"] = json.loads(req.data.decode("utf-8"))  # type: ignore[attr-defined]
            return _FakeResp(b'{"ok": true, "delivered": 1}')

        payload = build_tellmesh_payload({"ip": "192.168.188.95", "mac": "aa:bb:cc:dd:ee:01", "interface": "enp90s0", "pairing": info})
        res = send_tellmesh_notify("hsc_validtoken123", payload, opener=_fake_open)
        self.assertTrue(res["ok"])
        self.assertEqual(res["delivered"], 1)
        self.assertEqual(captured["auth"], "Bearer hsc_validtoken123")
        self.assertNotIn("url", captured["body"])  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            arp_file = Path(tmp) / "arp"
            arp_file.write_text(
                "IP address HW type Flags HW address Mask Device\n192.168.188.95 0x1 0x2 aa:bb:cc:dd:ee:01 * enp90s0\n",
                encoding="utf-8",
            )
            with mock.patch.dict("os.environ", {"TELLMESH_NOTIFY_TOKEN": ""}, clear=False):
                rc = main([
                    "discover", "--arp-file", str(arp_file), "--state-file", str(Path(tmp) / "seen.json"),
                    "--no-mdns", "--notify-tellmesh",
                ])
                self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
