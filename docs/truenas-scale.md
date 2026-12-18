# TrueNAS SCALE Replication Setup (IPv6-over-WireGuard)

Replicate encrypted OpenZFS datasets from TrueNAS SCALE over an in-tunnel WireGuard SSH connection using a **TrueNAS Cron Job** wrapped in `zebractl run` for exit-code + dead-man's-switch heartbeat telemetry.

> **Important (`zz-gatekeeper` compatibility):** Do **not** use the TrueNAS SCALE WebUI **Data Protection -> Replication Tasks** (`zettarepl`) wizard against `zz-gatekeeper`. `zettarepl` wraps every SSH command inside `sh -c 'PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin ...'` and defaults to `zfs set readonly=on`, both of which `zz-gatekeeper` unconditionally rejects by design. Use a TrueNAS **Cron Job** with `syncoid` (`--no-privilege-elevation --no-sync-snap --compress=none --sendoptions="w"`) or raw `zfs send -w` as shown below.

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
AllowedIPs = fd7a:eb7a::1/128
PersistentKeepalive = 25
```

Bring up the interface (`wg-quick up wg-zebra`, and add it under **System Settings -> Advanced -> Init/Shutdown Scripts** as a Post-Init Command), then trust the SSH host key once:

```bash
install -d -m 0700 /root/.ssh
ssh-keyscan -6 -H fd7a:eb7a::1 >> /root/.ssh/known_hosts
```

## 3. Schedule Replication via TrueNAS Cron Job

1. Create periodic snapshots on your encrypted source dataset under **Data Protection -> Periodic Snapshot Tasks** (e.g., hourly/daily on `pool/encrypted-data`).
2. Go to **System Settings -> Advanced -> Cron Jobs -> Add** (User: `root`, Schedule: e.g. daily `0 3 * * *`) with one of the commands below:

   **Option A — Using `syncoid` + `zebractl run`:**

   ```bash
   /usr/local/bin/zebractl run \
     --slug truenas-pool \
     --endpoint http://[fd7a:eb7a::1]:8080 \
     --interval 24h \
     --grace 1h \
     -- \
     syncoid \
       --sshkey=/root/.zebractl/id_ed25519_zebractl \
       --no-privilege-elevation \
       --no-sync-snap \
       --compress=none \
       --sendoptions="w" \
       --sshoption="BatchMode=yes" \
       pool/encrypted-data \
       zzsink@[fd7a:eb7a::1]:zebra/your-slug/truenas
   ```

   **Option B — Pure `zfs send -w` (no `syncoid` required):**

   Create a small script `/root/.zebractl/push.sh` (`chmod 0700`) and invoke it via `/usr/local/bin/zebractl run --slug truenas-pool --interval 24h --grace 1h -- /root/.zebractl/push.sh` so every snapshot uses raw `zfs send -w` into `ssh -i /root/.zebractl/id_ed25519_zebractl -o BatchMode=yes -o IdentitiesOnly=yes zzsink@fd7a:eb7a::1 zfs recv -u ...`.

## 4. Verify tunnel & heartbeat

```bash
zebractl check --endpoint http://[fd7a:eb7a::1]:8080/check
```
