# NimbusDNS

DNS-over-TLS server with web panel, DHCP, ad blocking, and admin auth.

## Features

- **DNS-over-TLS (DoT)** - Encrypted upstream DNS to Cloudflare, Google, Quad9, Mullvad, OpenDNS, AdGuard or any DoT server, with automatic failover
- **Ad Blocking** - StevenBlack hosts blocklist with auto-refresh, plus your own allow and deny rules
- **Web Panel** - Light and dark themes, live 24-hour activity chart, searchable query log, works on phones; no external requests
- **DHCP Server** - Built-in DHCP with lease table and device vendor lookup
- **Query Log** - Search by domain, client or status; block or allow a domain straight from the log
- **Client queries behind Windows AD DNS** - A collector on the DNS server sends real client IPs to a separate "İstemci Sorguları" tab ([setup](docs/client-queries.md))
- **Performance** - Rust, in-memory cache, batch DB writes, EDNS0, graceful shutdown

## Screenshots

![Overview](docs/screenshots/overview.jpg)

| Query log | DHCP |
|---|---|
| ![Query log](docs/screenshots/query-log.jpg) | ![DHCP](docs/screenshots/dhcp.jpg) |
| **Upstream DNS** | **Settings** |
| ![Upstream DNS](docs/screenshots/upstreams.jpg) | ![Settings](docs/screenshots/settings-dark.jpg) |

<sub>Screenshots show demo data.</sub>

## Quick Start

### Docker

```bash
docker pull ismkdc/nimbusdns:latest

docker run -d --name nimbusdns --restart unless-stopped --network host \
  -v /etc/nimbusdns/nimbus.toml:/etc/nimbusdns/nimbus.toml \
  -v nimbusdns-data:/var/lib/nimbusdns \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  ismkdc/nimbusdns:latest
```

### Docker Compose

```yaml
services:
  nimbusdns:
    image: ismkdc/nimbusdns:latest
    container_name: nimbusdns
    restart: unless-stopped
    network_mode: "host"
    cap_add:
      - NET_ADMIN
      - NET_BIND_SERVICE
    volumes:
      - /etc/nimbusdns/nimbus.toml:/etc/nimbusdns/nimbus.toml
      - nimbusdns-data:/var/lib/nimbusdns

volumes:
  nimbusdns-data:
```

Save as `docker-compose.yml` and run:

```bash
docker compose up -d
```

Open http://localhost:8181 to access the web panel.

## Configuration

Place `nimbus.toml` at `/etc/nimbusdns/nimbus.toml`:

```toml
[dns]
upstreams = [
  {Tls = {address = "8.8.8.8", port = 853, hostname = "dns.google"}},
  {Tls = {address = "8.8.4.4", port = 853, hostname = "dns.google"}},
]
bind = "0.0.0.0:53"
blocking-mode = "NULL"
query-log = true

[webserver]
ports = ["8181o"]

[dhcp]
enabled = true
pool-start = "192.168.1.100"
pool-end = "192.168.1.200"
router = "192.168.1.1"
lease-time = 86400

[blocking]
source-url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
refresh-interval = 86400

[misc]
enable-ipv6 = false
```

## Build from Source

```bash
cargo build --release --bin nimbusdns
```

## Docker Build

```bash
docker build -t nimbusdns .
```

## License

[MIT](LICENSE)
