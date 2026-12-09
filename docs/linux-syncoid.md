# Linux `syncoid` + systemd Timer with `zebractl` Heartbeat

Combining [`syncoid`](https://github.com/jimsalterjrs/sanoid) with `zebractl run` gives you zero-knowledge raw encrypted ZFS replication (`zfs send -w`) plus dead-man's-switch cron alerting if backups ever fail or silently stop running.

## 1. WireGuard Tunnel (`/etc/wireguard/zpoolzebra.conf`)

Generate keys and print the config with `zebractl init --write --dir /etc/zebractl`, then:

```bash
systemctl enable --now wg-quick@zpoolzebra
```

## 2. Systemd Service (`/etc/systemd/system/zpoolzebra-sync.service`)

```ini
[Unit]
Description=Encrypted Offsite ZFS Replication (syncoid + zebractl)
After=network-online.target wg-quick@zpoolzebra.service zfs.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/zebractl run \
  --slug nightly-tank \
  --endpoint http://[fd7a:eb7a::1]:8080 \
  -- \
  /usr/sbin/syncoid \
    --sshkey=/etc/zebractl/id_ed25519_zebractl \
    --sshport=22 \
    --no-sync-snap \
    --sendoptions="w" \
    --compress=none \
    tank/data \
    zz-backup@[fd7a:eb7a::1]:tank/backups/your-slug/tank-data
```

> Note: When pushing to a host protected by `zz-hold` (`zz-gatekeeper` + root `zfs-holdd`), omit `--create-bookmark` or `--delete-target-snapshots`; remote snapshot deletion is intentionally blocked by `root` holds until `--retention` expires.

## 3. Systemd Timer (`/etc/systemd/system/zpoolzebra-sync.timer`)

```ini
[Unit]
Description=Run offsite ZFS replication every 4 hours

[Timer]
OnCalendar=*-*-* 00/4:15:00
RandomizedDelaySec=120
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and test:

```bash
systemctl daemon-reload
systemctl enable --now zpoolzebra-sync.timer
systemctl start zpoolzebra-sync.service
journalctl -u zpoolzebra-sync.service -f
```
