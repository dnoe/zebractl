# OPNsense WireGuard Client Setup for `/128` Offsite ZFS Tunnels

## 1. Local Instance (**VPN -> WireGuard -> Instances -> +**)

- **Name:** `zpoolzebra`
- **Public / Private Key:** generated via `zebractl init`
- **Tunnel Address:** `fd7a:eb7a:XXXX::2/128`
- **MTU:** `1420`

## 2. Peer (**VPN -> WireGuard -> Peers -> +**)

- **Name:** `zpoolzebra-ingest`
- **Public Key:** server WireGuard public key
- **Allowed IPs:** `fd7a:eb7a::/32`
- **Endpoint Address:** `ingest.zpoolzebra.net`
- **Endpoint Port:** `51820`
- **Keepalive interval:** `25`

Link the peer to your `zpoolzebra` instance and enable WireGuard (**VPN -> WireGuard -> Settings -> Enable WireGuard**).

## 3. Assign Interface & Firewall Rule

1. **Interfaces -> Assignments:** assign `wgX` as `WG_ZEBRA`, enable it (leave IPv6 Configuration Type as `None` since WireGuard manages `fd7a:eb7a:XXXX::2/128`).
2. **Firewall -> Rules -> `WG_ZEBRA`:** allow outbound IPv6 TCP to `fd7a:eb7a::/32` ports `22` (SSH) and `8080` (`zebractl run` heartbeat).
3. If your NAS sits behind OPNsense, configure Outbound NAT / NPTv6 so traffic from the NAS subnet destined for `fd7a:eb7a::/32` translates to `fd7a:eb7a:XXXX::2`, **or** terminate WireGuard directly on the ZFS host itself so its source IP is natively `fd7a:eb7a:XXXX::2`.
