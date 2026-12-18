# zebractl — Client Helper & WireGuard + ZFS Config Generator

[![CI](https://github.com/dnoe/zebractl/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/zebractl/actions/workflows/ci.yml)

Zero-dependency Go CLI for ZpoolZebra and self-hosted WireGuard + ZFS replication targets (`zz-hold`).

**[zpoolzebra.net](https://zpoolzebra.net)** · **[Setup Docs](https://zpoolzebra.net/docs)** · **[LLMs.txt](https://zpoolzebra.net/llms.txt)**

ZpoolZebra works completely agentlessly with stock `wg`, `syncoid`, and `curl`, and `zebractl` is an optional single binary that handles three common tasks cleanly:

1. **`zebractl run --slug nightly-pg --interval 24h --grace 30m -- pg_dump ...`**
   Runs any backup or cron command, captures its exact exit code and duration (`dur_ms`), sends an authenticated in-tunnel heartbeat ping (`POST /beat/<slug>?exit=...&dur_ms=...&interval_sec=...&grace_sec=...`), and exits with the wrapped command's exact exit code.
2. **`zebractl check`**
   Queries the tunnel diagnostic `/check` endpoint and pretty-prints your outer WAN IP, ISP ASN/org, CG-NAT mapped UDP port (`endpoint_port`), and WireGuard handshake status.
3. **`zebractl init`**
   Generates local WireGuard (`Curve25519`) and OpenSSH (`ed25519`) keypairs safely in pure Go (written `0600` on disk with `--write`) and prints ready-to-paste `wg-quick` and `syncoid` configs.

## Installation

```bash
brew install dnoe/tap/zebractl
# or
go install github.com/dnoe/zebractl/cmd/zebractl@latest
```

Requires Go 1.23+ (zero external module dependencies).

## Quick Examples

```bash
# Generate keys locally and print wg-quick + syncoid snippets
zebractl init --write --tunnel-v6 fd7a:eb7a:1001::2/128 --server-pubkey <PUBKEY>

# Verify WireGuard connectivity & CG-NAT / ASN telemetry
zebractl check --endpoint http://[fd7a:eb7a::1]:8080/check

# Trust the remote SSH host key once inside the WireGuard tunnel
ssh-keyscan -6 -H fd7a:eb7a::1 >> ~/.ssh/known_hosts

# Wrap a replication job and report exit code + runtime + dead-man interval into the tunnel
zebractl run --slug nightly-nas --interval 24h --grace 30m -- \
  syncoid --sshkey=~/.config/zebractl/id_ed25519_zebractl --no-privilege-elevation --no-sync-snap --compress=none --sendoptions="w" \
  tank/data zz-backup@[fd7a:eb7a::1]:tank/backups/alice/data
```

## Platform Recipes (`docs/`)

- [TrueNAS SCALE Offsite Replication](https://zpoolzebra.net/docs/truenas-scale-offsite-replication) ([local recipe](docs/truenas-scale.md))
- [Linux `syncoid` + systemd Timer & Heartbeats](https://zpoolzebra.net/docs/linux-syncoid-systemd-heartbeats) ([local recipe](docs/linux-syncoid.md))
- [Ransomware-Immutable ZFS Backups (`zfs hold`)](https://zpoolzebra.net/docs/ransomware-immutable-zfs-backups)
- [Dual-WAN & Starlink CG-NAT WireGuard Failover](https://zpoolzebra.net/docs/dual-wan-starlink-cgnat-failover)
- [UniFi OS & OPNsense WireGuard ULA Routing](https://zpoolzebra.net/docs/unifi-opnsense-wireguard-ula) ([UniFi](docs/unifi-os.md) · [OPNsense](docs/opnsense.md))
- [Complete Documentation Index](https://zpoolzebra.net/docs) · [LLMs.txt](https://zpoolzebra.net/llms.txt)

## Companion Open-Source Toolkit & Managed Vault (`zpoolzebra.net`)

- [ZpoolZebra vs. rsync.net, BorgBase & Wasabi](https://zpoolzebra.net/docs/zpoolzebra-vs-rsync-net-borgbase-wasabi)

| Deployment Model | Self-Hosted (`zebractl` + [`dnoe/zz-hold`](https://github.com/dnoe/zz-hold), `$0`) | Managed [ZpoolZebra](https://zpoolzebra.net) |
| --- | --- | --- |
| Best for | Teams with an existing secondary offsite ZFS server | Zero-maintenance offsite ZFS vaults & 15s dual-WAN WireGuard dead-man witnesses |
| Trust Boundary & Alerts | You host and monitor the remote ZFS pool & alerts | Managed GCP OpenZFS state vaults (`14d`/`30d` root `zfs hold`), `/128` ULA WireGuard tunnels & BGP ASN failover alerts |
| Pricing | `$0` (MIT open source) | `$7/mo` (`$70/yr`) Witness (14-day free trial); `$19/mo` (`$190/yr`) Herd 100G; `$39/mo` (`$390/yr`) Vault 250G (14-day money-back guarantee) |

## License

MIT — see [`LICENSE`](LICENSE).
