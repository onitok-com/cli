# onitok-com/cli

Bezależnościowy operator CLI (`onitok`) w Pythonie 3.11+ dla wdrożeń **[onitok-com/local-box](https://github.com/onitok-com/local-box)**.

## Polecenia
- `onitok init --dir ../local-box --domain onitok.internal --tenant firma-xyz` — generuje `.env` (chmod `0600`) z losowym `MCP_API_TOKEN` i blokuje pułapkę `.local`.
- `onitok doctor --dir ../local-box` — sprawdza Dockera, uprawnienia `.env` i wymagane pliki.
- `onitok tenant add / list` — zarządza organizacjami z walidacją `scope://<domain>/<org>/<project>`.
- `onitok cert export` — eksportuje Root CA z Caddy wraz ze skryptami dla Windows GPO, macOS, Linux, iOS i Android.
- `onitok discover [--probe-http] [--notify-tellmesh] [--dry-run] [--json]` — skanuje lokalne urządzenia LAN (`/proc/net/arp` + opcjonalne `avahi-browse`), rozpoznaje panele parowania Onitok/HeyESP (wyłącznie prywatne adresy IPv4, bez redirectów) i wysyła powiadomienie Web Push przez `https://tellmesh.com/gw/v1/notify` (`TELLMESH_NOTIFY_TOKEN=hsc_…`) wyłącznie dla nowo wykrytych urządzeń (zapis `0600` w `~/.config/onitok/seen-devices.json`).
- `onitok line '<op>: <target> <json>'` — operator `data-plane.line/v1` zgodny z `wellmanifest/data-gateway` (`GW-UNSUPPORTED-001` fail-closed).

- [Dokumentacja (`docs/README.md`)](docs/README.md)
- [Katalog błędów (`errors/README.md`)](errors/README.md)
