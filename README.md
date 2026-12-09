# netbird-pia-exit

[![CI](https://github.com/lludlow/netbird-pia-exit/actions/workflows/ci.yml/badge.svg)](https://github.com/lludlow/netbird-pia-exit/actions/workflows/ci.yml)
[![Image](https://github.com/lludlow/netbird-pia-exit/actions/workflows/image.yml/badge.svg)](https://github.com/lludlow/netbird-pia-exit/pkgs/container/pia-wg)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Use [Private Internet Access](https://www.privateinternetaccess.com) as an exit node for [NetBird](https://netbird.io), the way Tailscale offers Mullvad exit nodes.

Each instance is one PIA region. Run as many as you like, and every one shows up as its own exit node in the NetBird app, next to your home exit:

```
NetBird app  →  Exit node:  ( ) Home   (•) PIA US East   ( ) PIA UK Streaming   ( ) None
```

Your other NetBird routes keep working while a PIA exit is selected. Your home LAN route is more specific than the exit's `0.0.0.0/0`, so `192.168.x.x` still goes home and everything else leaves through PIA.

It is two containers that share one network namespace:

- **`pia-wg`** (this project) keeps a PIA WireGuard tunnel up and routes traffic arriving from NetBird through it, fail closed.
- **`netbird`**, the official, unmodified NetBird client, joins your network as the exit node's routing peer.

```
your phone ──NetBird──▶ ┌─────────────── pod / compose project ───────────────┐
                        │  wt0 (netbird) ──▶ policy route ──▶ pia0 (pia-wg)  ──┼──▶ PIA region ──▶ internet
                        │                     kill switch: wt0 may only exit   │
                        │                     through pia0, never the uplink   │
                        └──────────────────────────────────────────────────────┘
```

## How it works

1. **Login.** `pia-wg` gets a PIA API token with your username and password (the same flow as PIA's official [manual-connections](https://github.com/pia-foss/manual-connections) scripts) and refreshes it before it expires.
2. **Server choice.** It downloads PIA's live server list, measures every WireGuard server in your region, and uses the fastest one that answers.
3. **Key registration.** It generates a fresh WireGuard key and registers it with that server's key API over TLS, pinned to PIA's CA. PIA server certificates name the server only in the subject CN, which Go's TLS stack no longer checks, so `pia-wg` verifies the full chain and the CN itself.
4. **Tunnel.** It brings up a kernel WireGuard interface (`pia0`) and adds one policy rule: packets that *arrive* on NetBird's `wt0` use a routing table whose only route is the tunnel. The host's own traffic, including the WireGuard handshake and NetBird's connections to its peers, keeps the normal routes, so NetBird stays fast and direct.
5. **Watchdog.** It checks the tunnel's handshakes every 15 seconds. When they stop (a server restart, an expired key, a network change), it removes the old peer, registers a new key on another server and carries on. No restart needed.

### Security model

- **Fail closed.** An nftables table installed *before* the tunnel comes up lets forwarded traffic leave only through `pia0`. While the tunnel is down or being rebuilt, forwarded traffic is dropped, never sent out your own connection. The table stays in place if `pia-wg` exits or crashes.
- **No LAN access through the exit.** Devices using the exit can reach the internet through PIA and nothing else: not the exit host's LAN, not the cluster network. (`ALLOW_LAN=true` changes this, but you probably want a normal NetBird route for that.)
- **No inbound.** Nothing from the PIA side can open connections into the container or through it.
- **IPv6 is blocked** for forwarded traffic, because PIA's WireGuard service is IPv4 only. NetBird clients also block IPv6 while an exit node is active.
- **Credentials** can come from files (`*_FILE`), so they never appear in the environment of the NetBird container.

## Requirements

- A PIA subscription.
- NetBird (cloud or self-hosted) and a personal access token for setup.
- Linux 5.6 or newer with WireGuard in the kernel (every current distribution, Talos, Unraid 6.10+).
- Docker or Kubernetes. On Kubernetes, `pia-wg` runs privileged and NetBird needs `NET_ADMIN`.

## 1. Pick regions

```sh
docker run --rm ghcr.io/lludlow/pia-wg:0.1 regions -filter streaming
```

```
ID              NAME                            COUNTRY  WG SERVERS
ca_ontario-so   CA Ontario Streaming Optimized  CA       3
uk_2            UK Streaming Optimized          GB       3
us-streaming    US East Streaming Optimized     US       2
...
```

## 2. Prepare NetBird

Each exit needs a peer group, a setup key that puts new peers in that group, and a `0.0.0.0/0` route served by the group. `scripts/netbird-exit.sh` creates all three and prints the setup key:

```sh
export NB_API_URL=https://netbird.example.com   # or https://api.netbird.io
export NB_TOKEN=nbp_...                         # personal access token
scripts/netbird-exit.sh pia-us-michigan personal "PIA US Michigan"
```

`personal` is the existing group of devices allowed to use the exit. The route targets the peer *group*, not a peer, and the setup key is ephemeral, so a restarted container registers as a new peer, inherits the route, and the old peer is cleaned up automatically. Auto Apply is off, so the exit appears as a choice in the NetBird app instead of switching your devices over.

Your access policies must let the distribution group reach the exit's peer group (the default "All" policy does). Use a DNS server that is reachable through the exit, or one on your own network routed over NetBird, so lookups do not leak outside the tunnel.

## 3a. Run with Docker Compose

One region:

```sh
cp -r deploy/compose pia-us-michigan && cd pia-us-michigan
mkdir -p secrets && chmod 700 secrets
printf '%s' 'p1234567'  > secrets/pia_username
printf '%s' 'password'  > secrets/pia_password
printf '%s' 'SETUP-KEY' > secrets/nb_setup_key
# edit compose.yaml: PIA_REGION, NB_MANAGEMENT_URL, NB_HOSTNAME
docker compose up -d
docker compose logs -f pia-wg
```

Several regions on one host: [`deploy/compose-multi`](deploy/compose-multi/compose.yaml) runs four exits (US East, US Streaming, CA Ontario Streaming, UK Streaming) from one file and one set of PIA credentials. Create a setup key per exit with `scripts/netbird-exit.sh`, save each as `secrets/nb_<exit>`, and drop the pairs you do not need. A small VPS handles four exits easily; check the [firewall note](#troubleshooting) if your provider filters UDP.

## 3b. Run on Kubernetes

`deploy/kubernetes` has a namespace and one Deployment. `pia-wg` runs as a [native sidecar](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/), so NetBird only starts after the tunnel and kill switch are up.

```sh
kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl -n pia-exit create secret generic pia-credentials \
  --from-literal=username=p1234567 --from-literal=password='...'
kubectl -n pia-exit create secret generic pia-us-michigan-netbird \
  --from-literal=setup-key='SETUP-KEY'
# edit deployment.yaml: NB_MANAGEMENT_URL (and region/name for more exits)
kubectl apply -k deploy/kubernetes
```

For several regions, copy the Deployment and change its name, `PIA_REGION`, `NB_HOSTNAME` and the setup key Secret. Keep `replicas: 1`.

## Configuration

| Variable | Default | |
|---|---|---|
| `PIA_REGION` | *(required)* | Region id from `pia-wg regions` |
| `PIA_USERNAME` / `PIA_USERNAME_FILE` | *(required)* | PIA username, or a file containing it |
| `PIA_PASSWORD` / `PIA_PASSWORD_FILE` | *(required)* | PIA password, or a file containing it |
| `FORWARD_INTERFACES` | `wt0` | Comma-separated interfaces whose traffic must exit through PIA |
| `WG_INTERFACE` | `pia0` | Tunnel interface name |
| `WG_MTU` | `1420` | Tunnel MTU (TCP MSS is clamped to it) |
| `ROUTE_TABLE` | `20553` | Policy routing table for forwarded traffic |
| `RULE_PRIORITY` | `2000` | Priority of the `iif <forward> lookup <table>` rule |
| `ALLOW_LAN` | `false` | Let exit users reach networks outside the tunnel |
| `CHECK_INTERVAL` | `15s` | How often handshakes are checked |
| `HANDSHAKE_TIMEOUT` | `3m` | Rebuild the tunnel when the last handshake is older than this |
| `TOKEN_LIFETIME` | `20h` | Reuse a PIA token for this long (tokens last 24h) |
| `HEALTH_ADDR` | `:9586` | Health and metrics listener |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

### Health and metrics

- `GET /healthz`: 200 while the supervisor loop is running (liveness).
- `GET /readyz`: 200 while the tunnel has a recent handshake (readiness, Docker `HEALTHCHECK`).
- `GET /metrics`: Prometheus metrics: `pia_wg_up`, `pia_wg_last_handshake_timestamp_seconds`, `pia_wg_receive_bytes_total`, `pia_wg_transmit_bytes_total`, `pia_wg_reconnects_total`, `pia_wg_info{region,region_name,server}`.

## Troubleshooting

- **`the kernel has no WireGuard support`**: the host kernel lacks WireGuard. Load the `wireguard` module or use a newer kernel.
- **`PIA rejected the username or password`**: check the credentials. `pia-wg` waits 10 minutes between attempts so it does not lock your account.
- **All servers in a region time out**: some ISPs have broken routes to some PIA ranges. Test with `nc -vz <server ip> 1337` from the host; if another network can reach it, run that region's exit somewhere else (a cheap VPS works well).
- **`no handshake ... rebuilding` in a loop, 0 B received**: something drops the server's UDP replies. PIA's WireGuard servers answer *from* port 1337. Stateless provider firewalls (OVH's Edge Network Firewall, some cloud security groups) need an explicit rule accepting inbound UDP with **source** port 1337. Confirm with `tcpdump -ni <wan iface> udp port 1337`: outbound packets with no replies means a firewall. Rules can take a few minutes to apply.
- **Exit selected but no internet**: check `pia-wg` is ready (`/readyz`), that the NetBird peer is online and in the exit's peer group, and that a policy allows your device's group to reach it.

## Limitations

- One region per instance. A NetBird peer can offer only one exit node.
- IPv4 only, like PIA's WireGuard service.
- No PIA port forwarding (an exit node does not need it).
- `pia-wg` does not change DNS. Your devices use whatever DNS NetBird gives them.

## Why not gluetun?

[gluetun](https://github.com/qdm12/gluetun) is excellent for putting *containers* behind a VPN. An exit node is the other way around: traffic arrives from other machines over NetBird and has to be forwarded out. That needs policy routing that leaves NetBird's own peer connections alone, a forward-path kill switch, NAT and MSS clamping, and none of gluetun's DNS or HTTP proxy layers. `pia-wg` does only that: one static Go binary, kernel WireGuard and nftables, no entrypoint scripts.

## Development

```sh
go test -race ./...
PIA_LIVE=1 go test -run TestLiveTLS -v ./internal/pia        # real PIA servers, no credentials
PIA_LIVE=1 PIA_USERNAME_FILE=... PIA_PASSWORD_FILE=... \
  go test -run TestLiveAddKey -v ./internal/pia                 # real login and key registration
```

Not affiliated with Private Internet Access or NetBird. MIT licensed.
