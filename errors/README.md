# Katalog błędów (`onitok-com/cli`)

| Kod | Objaw | Przyczyna | Rozwiązanie |
| --- | --- | --- | --- |
| `mdns_local_forbidden_use_internal_or_lan_domain` | `onitok init` odrzuca domenę `.local` | RFC 6762 mDNS psuje subdomeny na macOS/iOS/Android | Użyć `.internal` lub `*.lan.onitok.com` |
| `scope_invalid` | `onitok tenant add` odrzuca zakres | Niepoprawna gramatyka `scope://` | Podać `scope://<domain>/<org>/<project>` |
| `GW-UNSUPPORTED-001` | `onitok line` zwraca błąd `data-gateway` | Nieznana operacja linii | Użyć `config.read`, `tenant.inspect` lub `resource.read` |
