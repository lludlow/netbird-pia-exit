# How it works

`pia-wg` does these tasks in sequence:

1. [Install the kill switch](#kill-switch).
2. [Get a PIA token](#login).
3. [Select a server](#server-selection).
4. [Register a WireGuard key](#key-registration).
5. [Open the tunnel](#tunnel-and-routing).
6. [Monitor the tunnel](#monitoring-and-recovery).

The `netbird` container starts only after the tunnel is ready. Thus the kill switch is always in place before NetBird can send traffic.

## Login

`pia-wg` sends your PIA username and password to the PIA token API. This is the same procedure that the official PIA [manual-connections](https://github.com/pia-foss/manual-connections) scripts use.

A PIA token is valid for 24 hours. `pia-wg` uses a token for 20 hours, and then it gets a new token. You can change this time with `TOKEN_LIFETIME`.

If PIA does not accept the username or password, `pia-wg` waits 10 minutes before it tries again. This prevents a lock on your PIA account.

## Server selection

1. `pia-wg` downloads the PIA server list. It keeps the list for one hour.
2. It finds the WireGuard servers in your region.
3. It measures the TCP connection time to port 1337 on each server.
4. It uses the server with the shortest time.

If a server fails, `pia-wg` tries the other servers before it retries that server. This includes servers that accept keys but fail to establish a handshake.

After all servers fail, `pia-wg` starts a new attempt with the fastest server. A healthy handshake or a new server list clears the failure history.

## Key registration

For each connection, `pia-wg` makes a new WireGuard key pair. It sends the public key to the key API of the server on port 1337. The server replies with its public key, its WireGuard port, and the tunnel IP address of the client.

The connection to the key API uses TLS. `pia-wg` accepts only certificates that the PIA certificate authority (CA) signed. The PIA CA certificate is in the binary.

PIA server certificates identify the server in the subject common name (CN) only. The Go TLS library does not examine the CN. Thus `pia-wg` does a check of the certificate chain, and then it compares the CN with the server name.

## Tunnel and routing

`pia-wg` makes a kernel WireGuard interface with the name `pia0`. It adds one policy routing rule:

```
ip rule:   iif wt0 lookup 20553   (priority 2000)
table 20553:   default dev pia0
```

Only packets that come in on `wt0` (the NetBird interface) use this table. All other traffic uses the usual routes of the host. This includes:

- The WireGuard packets from `pia0` to the PIA server.
- The connections from NetBird to the other NetBird peers.

Thus the NetBird connections stay direct and fast. Only the traffic of the exit node goes through PIA.

## Kill switch

Before the tunnel opens, `pia-wg` installs the nftables table `inet pia_wg`. The table has these rules:

| Chain | Rule |
|---|---|
| `forward` | Drop all forwarded IPv6 traffic to or from `wt0`. |
| `forward` | From `pia0`, accept replies only. Drop all new connections from `pia0`. |
| `forward` | Traffic from `wt0` can go out through `pia0` only. Drop all other traffic from `wt0`. |
| `forward` | Clamp the TCP MSS of traffic to `pia0` to the path MTU. |
| `input` | From `pia0`, accept replies only. |
| `postrouting` | Masquerade (source NAT) all traffic that goes out through `pia0`. |

If the tunnel is down, the forwarded traffic is dropped. This also occurs while `pia-wg` replaces the tunnel. The traffic does not go out through the uplink of the host.

The table stays in place when `pia-wg` stops or crashes. `pia-wg` replaces the full table each time that it starts.

## Monitoring and recovery

`pia-wg` examines the tunnel every 15 seconds (`CHECK_INTERVAL`). It replaces the tunnel in these conditions:

- The first handshake does not occur in 45 seconds.
- The last handshake is older than 3 minutes (`HANDSHAKE_TIMEOUT`).

To replace the tunnel, `pia-wg` removes the old peer, selects a different server, registers a new key, and configures the tunnel again. The container does not restart.

If an attempt fails, `pia-wg` waits before the next attempt. The wait starts at 1 second and doubles after each failure, to a maximum of 2 minutes.

When `pia-wg` stops, it removes the PIA peer from `pia0`. The kill switch stays in place.

## Security

| Item | Behavior |
|---|---|
| Kill switch | Forwarded traffic goes out through PIA or it is dropped. Refer to [Kill switch](#kill-switch). |
| LAN access | Devices that use the exit node can only get access to the internet through PIA. They cannot get access to the LAN of the exit host or to the cluster network. `ALLOW_LAN=true` changes this. For LAN access, use a usual NetBird network route instead. |
| Inbound traffic | Nothing on the PIA side can open a connection into the instance or through it. |
| IPv6 | Forwarded IPv6 traffic is dropped. The PIA WireGuard service is IPv4 only. The NetBird client also blocks IPv6 while an exit node is active. |
| Credentials | `pia-wg` can read credentials from files (`*_FILE` variables). The credentials are not in the environment of the `netbird` container. |
| TLS | The key API accepts only the PIA CA. Refer to [Key registration](#key-registration). |

### Routes on your devices

When a device selects a PIA exit node, it gets a route for `0.0.0.0/0` through the exit node. The device keeps its other NetBird routes. A more specific route has priority. For example, a route for `192.168.10.0/24` sends LAN traffic home, and all other traffic goes through PIA.

### DNS

`pia-wg` does not change DNS. Your devices use the DNS servers that NetBird gives them. If these servers are on your home network, your DNS queries go home through NetBird, not through PIA. Some streaming services use the location of the DNS resolver to select a server. Usually this has no effect, because the services identify your region from your IP address.
