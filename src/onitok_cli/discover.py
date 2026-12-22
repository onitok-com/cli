"""Zero-dependency LAN discovery and first-seen TellMesh Web Push notifier."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

DEFAULT_TELLMESH_NOTIFY_URL = "https://tellmesh.com/gw/v1/notify"
DEFAULT_STATE_FILE = Path.home() / ".config" / "onitok" / "seen-devices.json"
DEFAULT_ARP_PATH = Path("/proc/net/arp")
VIRTUAL_IFACE_PREFIXES = ("docker", "br-", "veth", "virbr", "cni", "flannel", "lo")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
PAIRING_MARKERS = (
    ("heyesp", "heyesp"),
    ("zaloguj pa", "heyesp-personauth"),
    ("pa auth", "heyesp-personauth"),
    ("nano-onitok-net", "nano-onitok-net"),
    ("onitok", "onitok-device"),
    ("personauth", "personauth-device"),
)
MAX_PROBE_BYTES = 16384


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _is_lan_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return (addr.is_private or addr.is_link_local) and not addr.is_loopback and not addr.is_multicast


def parse_arp_table(text: str, *, include_docker: bool = False) -> list[dict[str, Any]]:
    """Parse Linux /proc/net/arp entries into normalized LAN neighbour records."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for raw_line in text.splitlines()[1:]:
        parts = raw_line.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, flags, mac_raw, _mask, device = parts[:6]
        mac = mac_raw.strip().lower()
        if flags == "0x0" or mac == "00:00:00:00:00:00" or not MAC_RE.match(mac):
            continue
        if not _is_lan_ipv4(ip):
            continue
        if not include_docker and device.startswith(VIRTUAL_IFACE_PREFIXES):
            continue
        key = (mac, ip)
        if key not in found:
            found[key] = {
                "key": mac,
                "ip": ip,
                "mac": mac,
                "interface": device,
                "source": "arp",
            }
    return sorted(found.values(), key=lambda d: (ipaddress.IPv4Address(d["ip"]), d["mac"]))


def discover_mdns(
    *,
    service_type: str = "_onitok._tcp",
    timeout: float = 2.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    """Optionally query Avahi mDNS records; returns [] when unavailable."""
    avahi = shutil.which("avahi-browse")
    if avahi is None:
        return []
    try:
        proc = runner(
            [avahi, "-rtpk", service_type],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []

    records: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if not line.startswith("=;"):
            continue
        fields = line.split(";")
        if len(fields) < 9:
            continue
        iface, proto, name, svc, _domain, host, ip, port = fields[1:9]
        if proto != "IPv4" or not _is_lan_ipv4(ip):
            continue
        records[ip] = {
            "key": f"ip:{ip}",
            "ip": ip,
            "mac": "",
            "interface": iface,
            "source": "mdns",
            "mdns_name": name,
            "mdns_service": svc,
            "hostname": host,
            "port": int(port) if port.isdigit() else 80,
        }
    return sorted(records.values(), key=lambda d: ipaddress.IPv4Address(d["ip"]))


def probe_pairing_endpoint(
    ip: str,
    *,
    timeout: float = 1.5,
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Safely probe one private/link-local IPv4 host for Onitok/HeyESP pairing UI."""
    if not _is_lan_ipv4(ip):
        return None
    url = f"http://{ip}/"
    req = urllib.request.Request(url, headers={"User-Agent": "onitok-discover/1"}, method="GET")
    open_fn = opener or urllib.request.build_opener(_NoRedirectHandler()).open
    try:
        with open_fn(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            headers = {k.lower(): v for k, v in dict(getattr(resp, "headers", {}) or {}).items()}
            body = resp.read(MAX_PROBE_BYTES).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        headers = {k.lower(): v for k, v in dict(exc.headers or {}).items()}
        body = ""
    except (OSError, urllib.error.URLError, ValueError):
        return None

    haystack = body.lower()
    kind = ""
    if "x-onitok-device" in headers:
        kind = headers["x-onitok-device"].strip()[:64] or "onitok-device"
    else:
        for marker, label in PAIRING_MARKERS:
            if marker in haystack:
                kind = label
                break
    if not kind:
        return None

    m = TITLE_RE.search(body)
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""
    return {
        "url": url,
        "http_status": status,
        "kind": kind,
        "title": title,
    }


def load_seen_devices(path: Path) -> dict[str, dict[str, Any]]:
    """Load persisted seen-device records keyed by MAC (or ip:<addr>)."""
    if not path.is_file():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    devices = doc.get("devices") if isinstance(doc, dict) else None
    if not isinstance(devices, dict):
        raise ValueError("seen_devices_file_invalid")
    return devices


def save_seen_devices(path: Path, seen: dict[str, dict[str, Any]]) -> None:
    """Persist seen-device records with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, stat.S_IRWXU)
    except OSError:
        pass
    payload = {
        "schema": "onitok.seen-devices/v1",
        "devices": seen,
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    tmp.replace(path)


def build_tellmesh_payload(device: dict[str, Any]) -> dict[str, str]:
    """Build a TellMesh /gw/v1/notify payload without placing http:// LAN URLs in url."""
    label = (device.get("pairing") or {}).get("kind") or device.get("mdns_name") or "LAN device"
    ip = device["ip"]
    mac = device.get("mac") or "unknown"
    title = f"New {label}: {ip}"[:80]
    body_parts = [f"IP={ip}", f"MAC={mac}", f"if={device.get('interface', '?')}"]
    pairing = device.get("pairing")
    if pairing and pairing.get("url"):
        body_parts.append(f"pair={pairing['url']}")
    return {
        "title": title,
        "body": " ".join(body_parts)[:300],
        "tag": "onitok-discover",
    }


def send_tellmesh_notify(
    token: str,
    payload: dict[str, str],
    *,
    endpoint: str = DEFAULT_TELLMESH_NOTIFY_URL,
    timeout: float = 10.0,
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """POST one owner-scoped Web Push notification to TellMesh /gw/v1/notify."""
    tok = token.strip()
    if not tok.startswith("hsc_") or len(tok) < 12:
        raise ValueError("tellmesh_notify_token_invalid")
    if not endpoint.startswith("https://"):
        raise ValueError("tellmesh_notify_endpoint_must_be_https")
    url_field = payload.get("url", "")
    if url_field and not url_field.startswith("https://"):
        raise ValueError("tellmesh_notify_url_must_be_https")

    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body_bytes,
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "User-Agent": "onitok-discover/1",
        },
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            data = json.loads(resp.read(4096).decode("utf-8", errors="replace") or "{}")
            return {"ok": True, "http_status": status, "delivered": data.get("delivered", 0)}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "http_status": int(exc.code), "error": "http_error"}
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        return {"ok": False, "http_status": 0, "error": type(exc).__name__}


def merge_devices(
    arp_devices: list[dict[str, Any]],
    mdns_devices: list[dict[str, Any]],
    explicit_hosts: list[str],
) -> list[dict[str, Any]]:
    """Merge ARP, mDNS, and explicit LAN host records without duplicating IPs."""
    by_ip: dict[str, dict[str, Any]] = {}
    for dev in arp_devices:
        by_ip[dev["ip"]] = dict(dev)
    for dev in mdns_devices:
        existing = by_ip.get(dev["ip"])
        if existing:
            for k in ("mdns_name", "mdns_service", "hostname", "port"):
                if k in dev:
                    existing[k] = dev[k]
            existing["source"] = f"{existing['source']}+mdns"
        else:
            by_ip[dev["ip"]] = dict(dev)
    for host in explicit_hosts:
        ip = host.strip()
        if not _is_lan_ipv4(ip):
            raise ValueError(f"host_not_private_ipv4:{ip}")
        by_ip.setdefault(
            ip,
            {"key": f"ip:{ip}", "ip": ip, "mac": "", "interface": "explicit", "source": "explicit"},
        )
    return sorted(by_ip.values(), key=lambda d: ipaddress.IPv4Address(d["ip"]))


def cmd_discover(args: argparse.Namespace) -> int:
    """Discover LAN devices and optionally notify the owner on TellMesh for first-seen hosts."""
    arp_path = Path(args.arp_file)
    arp_text = arp_path.read_text(encoding="utf-8", errors="replace") if arp_path.is_file() else ""
    arp_devices = parse_arp_table(arp_text, include_docker=bool(args.include_docker))
    mdns_devices = [] if args.no_mdns else discover_mdns(timeout=float(args.mdns_timeout))
    devices = merge_devices(arp_devices, mdns_devices, list(args.host or []))

    if args.probe_http:
        for dev in devices:
            info = probe_pairing_endpoint(dev["ip"], timeout=float(args.probe_timeout))
            if info is not None:
                dev["pairing"] = info

    if args.only_pairing:
        devices = [d for d in devices if d.get("pairing")]

    state_path = Path(args.state_file).expanduser().resolve()
    seen = load_seen_devices(state_path)
    new_devices = [d for d in devices if d["key"] not in seen]

    notifications: list[dict[str, Any]] = []
    if args.notify_tellmesh and new_devices:
        endpoint = str(args.tellmesh_url or DEFAULT_TELLMESH_NOTIFY_URL)
        token = os.environ.get("TELLMESH_NOTIFY_TOKEN", "").strip()
        if not args.dry_run and (not token.startswith("hsc_") or len(token) < 12):
            raise ValueError("missing_or_invalid_TELLMESH_NOTIFY_TOKEN")
        limit = max(0, int(args.max_notify))
        for dev in new_devices[:limit]:
            notif_payload = build_tellmesh_payload(dev)
            if args.dry_run:
                notifications.append({"key": dev["key"], "dry_run": True, "payload": notif_payload})
            else:
                res = send_tellmesh_notify(token, notif_payload, endpoint=endpoint)
                notifications.append({"key": dev["key"], "dry_run": False, **res})

    now_iso = datetime.now(timezone.utc).isoformat()
    if not args.dry_run and not args.no_save:
        for dev in devices:
            rec = seen.get(dev["key"], {"first_seen": now_iso})
            rec["ip"] = dev["ip"]
            rec["interface"] = dev.get("interface", "")
            rec["last_seen"] = now_iso
            if dev.get("pairing"):
                rec["kind"] = dev["pairing"]["kind"]
            seen[dev["key"]] = rec
        save_seen_devices(state_path, seen)

    result = {
        "schema": "onitok.discover/v1",
        "ok": all(n.get("ok", True) or n.get("dry_run") for n in notifications),
        "state_file": str(state_path),
        "dry_run": bool(args.dry_run),
        "devices": devices,
        "new_devices": [d["key"] for d in new_devices],
        "notifications": notifications,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Discovered {len(devices)} LAN device(s), {len(new_devices)} new (state={state_path})")
        for dev in devices:
            tag = " [NEW]" if dev["key"] in result["new_devices"] else ""
            pair = f" pair={dev['pairing']['kind']} ({dev['pairing']['url']})" if dev.get("pairing") else ""
            print(f"  - {dev['ip']} mac={dev.get('mac') or '-'} if={dev.get('interface', '-')}{pair}{tag}")
        for n in notifications:
            status = "dry-run" if n.get("dry_run") else ("sent" if n.get("ok") else f"failed:{n.get('http_status')}")
            print(f"  notify {n['key']}: {status}")
    return 0 if result["ok"] else 1
