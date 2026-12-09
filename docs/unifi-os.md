# UniFi OS (UDM / UCG) WireGuard Client Routing for `/128` ULA Backup Tunnels

Use this recipe when your UniFi gateway terminates WireGuard on behalf of an internal NAS, or when allowing NAS-to-remote IPv6 replication inside `fd7a:eb7a::/32`.

## Option A: NAS Terminates WireGuard Directly (Recommended)

Because WireGuard encapsulates `fd7a:eb7a::/32` over **IPv4 UDP port 51820** (no inbound ports needed!), UniFi requires zero port forwards:

1. Outbound firewall rule (LAN Out / Internet Out): allow UDP port `51820` to `ingest.zpoolzebra.net` (default-allowed on standard UniFi configs).
2. Inside the NAS, set `PersistentKeepalive = 25` so UniFi's UDP conntrack entry stays warm even across PPPoE/CG-NAT timeouts.
3. Verify the outer NAT mapping from the NAS:

```bash
zebractl check --endpoint http://[fd7a:eb7a::1]:8080/check
```

## Option B: UniFi Gateway Terminates WireGuard Client

In **UniFi Network -> Settings -> VPN -> VPN Client -> Create New -> WireGuard**:

1. **Configuration Method:** Manual (or upload the `.conf` printed by `zebractl init`).
2. **Local IP / Interface IPv6:** `fd7a:eb7a:XXXX::2/128`
3. **Peer Endpoint:** `ingest.zpoolzebra.net:51820`
4. **Allowed IPs:** `fd7a:eb7a::/32`
5. Add a **Policy-Based Route** targeting destination `fd7a:eb7a::/32` routed over the WireGuard Client interface for your NAS LAN IP, and ensure your UniFi LAN-to-VPN firewall rules allow TCP/22 (SSH) and TCP/8080 (heartbeat).
