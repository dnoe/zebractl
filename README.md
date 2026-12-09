# zebractl — Client Helper & WireGuard + ZFS Config Generator

[![CI](https://github.com/dnoe/zebractl/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/zebractl/actions/workflows/ci.yml)

Zero-dependency Go CLI for ZpoolZebra and self-hosted WireGuard + ZFS replication targets (`zz-hold`).

ZpoolZebra works completely agentlessly with stock `wg`, `syncoid`, and `curl`, and `zebractl` is an optional single binary that handles three common tasks cleanly:

1. **`zebractl run --slug nightly-pg -- pg_dump ...`**
   Runs any backup or cron command, captures its exact exit code and duration (`dur_ms`), sends an authenticated in-tunnel heartbeat ping (`POST /beat/<slug>?exit=...&dur_ms=...`), and exits with the wrapped command's exact exit code.
2. **`zebractl check`**
   Queries the tunnel diagnostic `/check` endpoint and pretty-prints your outer WAN IP, ISP ASN/org, CG-NAT mapped UDP port, and WireGuard handshake status.
3. **`zebractl init`**
   Generates local WireGuard (`Curve25519`) and OpenSSH (`ed25519`) keypairs safely in pure Go (written `0600` on disk with `--write`) and prints ready-to-paste `wg-quick` and `syncoid` configs.

## Installation

```bash
go install github.com/dnoe/zebractl/cmd/zebractl@latest
```

Requires Go 1.23+ (zero external module dependencies).

## Quick Examples

```bash
# Generate keys locally and print wg-quick + syncoid snippets
zebractl init --write --tunnel-v6 fd7a:eb7a:1001::2/128 --server-pubkey <PUBKEY>

# Verify WireGuard connectivity & CG-NAT / ASN telemetry
zebractl check --endpoint http://[fd7a:eb7a::1]:8080/check

# Wrap a replication job and report exit code + runtime into the tunnel
zebractl run --slug nightly-nas -- syncoid --sendoptions="w" tank/data zz-backup@[fd7a:eb7a::1]:tank/backups/alice/data
```

## Platform Recipes (`docs/`)

- [Linux `syncoid` + systemd timer](docs/linux-syncoid.md)
- [TrueNAS SCALE Replication Tasks](docs/truenas-scale.md)
- [UniFi OS WireGuard Client Routing](docs/unifi-os.md)
- [OPNsense WireGuard `/128` Setup](docs/opnsense.md)

## Companion Open-Source Toolkit

Looking to self-host the remote backup receiver with root-isolated ZFS `hold` locks? See [`github.com/dnoe/zz-hold`](https://github.com/dnoe/zz-hold) — or use the managed offsite pool & 2-region alerting service at **[ZpoolZebra](https://zpoolzebra.net)**.

## License

MIT — see [`LICENSE`](LICENSE).
