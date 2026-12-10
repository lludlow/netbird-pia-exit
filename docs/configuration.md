# Configuration

- [Environment variables](#environment-variables)
- [Commands](#commands)
- [Health and metrics](#health-and-metrics)
- [Logs](#logs)

## Environment variables

### Provider

| Variable | Default | Description |
|---|---|---|
| `VPN_PROVIDER` | `pia` | `pia`, `mullvad`, `ivpn`, `proton`, `airvpn`, or `wireguard`. |

Each provider has its own required variables, for example `PIA_REGION` or `MULLVAD_LOCATION`. Refer to [Providers](providers.md).

Each secret has a `_FILE` variable, for example `PIA_PASSWORD_FILE`. It contains the path of a file that contains the secret. Use the `_FILE` variables when possible. Then the credentials are not in the environment of the container.

### Optional

| Variable | Default | Description |
|---|---|---|
| `FORWARD_INTERFACES` | `wt0` | A comma-separated list of interfaces. Traffic that comes in on these interfaces must go out through the VPN. |
| `WG_INTERFACE` | `pia0` for PIA, `vpn0` for the other providers | The name of the WireGuard interface. |
| `STATE_DIR` | `/var/lib/pia-wg` | The directory for the saved Mullvad or IVPN key. Refer to [Keys and devices](providers.md#keys-and-devices). |
| `WG_MTU` | `1420` | The MTU of the WireGuard interface (1280 to 1500). The TCP MSS of forwarded traffic is clamped to it. |
| `ROUTE_TABLE` | `20553` | The policy routing table for forwarded traffic. |
| `RULE_PRIORITY` | `2000` | The priority of the `iif <interface> lookup <table>` rule (1 to 32765). |
| `ALLOW_LAN` | `false` | If `true`, forwarded traffic can also go to interfaces other than the tunnel. Refer to [Security](how-it-works.md#security). |
| `CHECK_INTERVAL` | `15s` | The time between two examinations of the tunnel. |
| `HANDSHAKE_TIMEOUT` | `3m` | If the last handshake is older than this time, `pia-wg` replaces the tunnel. |
| `TOKEN_LIFETIME` | `20h` | PIA only. The time that `pia-wg` uses one PIA token. A PIA token is valid for 24 hours. |
| `HEALTH_ADDR` | `:9586` | The listen address for the health and metrics endpoints. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |

Durations use the Go format, for example `30s`, `5m`, or `12h`.

If a value is not correct, `pia-wg` shows all errors and stops.

## Commands

| Command | Description |
|---|---|
| `pia-wg run` | Start the tunnel. This is the default command of the image. |
| `pia-wg locations` | Show the locations of the provider. `regions` is an alias. |
| `pia-wg healthcheck` | Exit with status 0 if the tunnel is ready. The Docker `HEALTHCHECK` uses this command. |
| `pia-wg version` | Show the version. |

### locations

```sh
docker run --rm -e VPN_PROVIDER=pia ghcr.io/lludlow/pia-wg:0.1 locations [-filter TEXT] [-json]
```

| Option | Description |
|---|---|
| `-filter TEXT` | Show only the locations with `TEXT` in the ID, the name, or the country. The comparison ignores case. |
| `-json` | Show the result as JSON. |

This command does not need credentials. It operates for `pia`, `mullvad`, and `ivpn`. The other providers get their servers from your config files.

## Health and metrics

`pia-wg` has an HTTP listener on `HEALTH_ADDR`.

| Endpoint | Status 200 when | Use |
|---|---|---|
| `GET /healthz` | The supervisor loop operates. | Liveness probe |
| `GET /readyz` | The tunnel has a handshake that is newer than `HANDSHAKE_TIMEOUT`. | Readiness probe, Docker health check |
| `GET /metrics` | Always. | Prometheus |

When `/readyz` is not ready, it returns status 503 and the reason, for example `waiting for first handshake`.

### Metrics

| Metric | Type | Description |
|---|---|---|
| `pia_wg_up` | Gauge | `1` if the tunnel is ready, `0` if not. |
| `pia_wg_last_handshake_timestamp_seconds` | Gauge | The time of the last handshake (Unix time). |
| `pia_wg_receive_bytes_total` | Counter | Bytes received through the tunnel. |
| `pia_wg_transmit_bytes_total` | Counter | Bytes sent through the tunnel. |
| `pia_wg_reconnects_total` | Counter | The number of times that `pia-wg` replaced the tunnel. |
| `pia_wg_info` | Gauge | Always `1`. The labels `provider`, `region`, `region_name`, and `server` identify the current connection. For providers other than PIA, `region` is the configured location. |

Example alert rule:

```yaml
- alert: VPNExitDown
  expr: pia_wg_up == 0
  for: 5m
  annotations:
    summary: "VPN exit {{ $labels.instance }} has no tunnel"
```

## Logs

`pia-wg` writes logs in JSON format to standard output. Important messages (`msg`):

| Message | Meaning |
|---|---|
| `kill switch installed` | The nftables table is in place. |
| `tunnel configured` | The tunnel is open. The log shows the provider, the location, the server, and the endpoint. |
| `tunnel unhealthy, rebuilding` | The handshake check failed. `pia-wg` replaces the tunnel. The field `reason` gives the cause. |
| `connect failed` | An attempt failed. The field `err` gives the cause, and `retry_in` gives the time to the next attempt. If the provider rejected the account, the next attempt is after 10 minutes. For example, `err` is `PIA rejected the username or password` or `Mullvad rejected the account number`. |
