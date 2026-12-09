# TrueNAS SCALE Replication Setup (IPv6-over-WireGuard)

TrueNAS SCALE makes offsite encrypted replication straightforward with **Replication Tasks** over an SSH connection + WireGuard interface.

## 1. Generate client keys

```bash
zebractl init --write --dir /root/.zebractl \
  --tunnel-v6 fd7a:eb7a:XXXX::2/128 \
  --server-pubkey <SERVER_WG_PUBKEY> \
  --dataset tank/backups/your-slug/truenas
```

Upload `/root/.zebractl/wg.pub` and `/root/.zebractl/id_ed25519_zebractl.pub` to your backup target (or ZpoolZebra portal).

## 2. Configure WireGuard interface on TrueNAS SCALE

In **System Settings -> Shell** (or init script so it survives upgrades):

```ini
# /etc/wireguard/wg-zebra.conf
[Interface]
PrivateKey = <contents of /root/.zebractl/wg.key>
Address = fd7a:eb7a:XXXX::2/128
MTU = 1420

[Peer]
PublicKey = <SERVER_WG_PUBKEY>
Endpoint = ingest.zpoolzebra.net:51820
AllowedIPs = fd7a:eb7a::/32
PersistentKeepalive = 25
```

Enable via Post-Init command: `wg-quick up wg-zebra`.

## 3. Add SSH Keypair & Connection in TrueNAS UI

1. Go to **Credentials -> Backup Credentials -> SSH Keypairs -> Add**.
   - Paste `/root/.zebractl/id_ed25519_zebractl` and `.pub`.
2. Go to **Credentials -> Backup Credentials -> SSH Connections -> Add**.
   - **Host:** `fd7a:eb7a::1`
   - **Username:** `zz-backup`
   - **Private Key:** select the keypair added above.
   - Click **Discover Remote Host Key**.

## 4. Create the Replication Task

1. Go to **Data Protection -> Replication Tasks -> Add**.
2. **Source:** select your encrypted dataset(s), e.g., `pool/encrypted-data`.
3. **Destination:** select your SSH connection, set **Destination Dataset** to `tank/backups/your-slug/truenas`.
4. **Encryption / Raw Stream:** enable **Properties / Include Dataset Properties** or **Full Filesystem Replication / Raw Stream (`-w`)** so ciphertext stays encrypted end-to-end without the remote ever holding your ZFS key!
5. **Retention / Pruning on Destination:** set Destination Snapshot Lifetime to **Same as Source** only if you are NOT using immutable remote `zfs hold` locks; with `zz-hold`, set Destination Snapshot Lifetime to **Never Delete** on push and let the remote `zfs-holdd` retention policy age out old holds cleanly.

## 5. Verify tunnel & heartbeat

```bash
zebractl check --endpoint http://[fd7a:eb7a::1]:8080/check
```
