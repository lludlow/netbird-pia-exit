# Configuration

- [Environment variables](#environment-variables)
- [Commands](#commands)
- [Health and metrics](#health-and-metrics)
- [Logs](#logs)

## Environment variables

### Required

| Variable | Description |
|---|---|
| `PIA_REGION` | The ID of the PIA region, for example `us-streaming`. To show the IDs, use the [`regions`](#regions) command. |
| `PIA_USERNAME` or `PIA_USERNAME_FILE` | The PIA username, or the path of a file that contains it. |
| `PIA_PASSWORD` or `PIA_PASSWORD_FILE` | The PIA password, or the path of a file that contains it. |

Use the `_FILE` variables when possible. Then the credentials are not in the environment of the container.

### Optional

| Variable | Default | Description |
|---|---|---|
| `FORWARD_INTERFACES` | `wt0` | A comma-separated list of interfaces. Traffic that comes in on these interfaces must go out through PIA. |
| `WG_INTERFACE` | `pia0` | The name of the WireGuard interface. |
| `WG_MTU` | `1420` | The MTU of the WireGuard interface (1280 to 1500). The TCP MSS of forwarded traffic is clamped to it. |
| `ROUTE_TABLE` | `20553` | The policy routing table for forwarded traffic. |
| `RULE_PRIORITY` | `2000` | The priority of the `iif <interface> lookup <table>` rule (1 to 32765). |
| `ALLOW_LAN` | `false` | If `true`, forwarded traffic can also go to interfaces other than the tunnel. Refer to [Security](how-it-works.md#security). |
| `CHECK_INTERVAL` | `15s` | The time between two examinations of the tunnel. |
| `HANDSHAKE_TIMEOUT` | `3m` | If the last handshake is older than this time, `pia-wg` replaces the tunnel. |
| `TOKEN_LIFETIME` | `20h` | The time that `pia-wg` uses one PIA token. A PIA token is valid for 24 hours. |
| `HEALTH_ADDR` | `:9586` | The listen address for the health and metrics endpoints. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |

Durations use the Go format, for example `30s`, `5m`, or `12h`.

If a value is not correct, `pia-wg` shows all errors and stops.

## Commands

| Command | Description |
|---|---|
| `pia-wg run` | Start the tunnel. This is the default command of the image. |
| `pia-wg regions` | Show the PIA regions that have WireGuard servers. |
| `pia-wg healthcheck` | Exit with status 0 if the tunnel is ready. The Docker `HEALTHCHECK` uses this command. |
| `pia-wg version` | Show the version. |

### regions

```sh
docker run --rm ghcr.io/lludlow/pia-wg:0.1 regions [-filter TEXT] [-json]
```

| Option | Description |
|---|---|
| `-filter TEXT` | Show only the regions with `TEXT` in the ID or the name. The comparison ignores case. |
| `-json` | Show the result as JSON. |

This command does not need PIA credentials.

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
| `pia_wg_info` | Gauge | Always `1`. The labels `region`, `region_name`, and `server` identify the current connection. |

Example alert rule:

```yaml
- alert: PIAExitDown
  expr: pia_wg_up == 0
  for: 5m
  annotations:
    summary: "PIA exit {{ $labels.instance }} has no tunnel"
```

## Logs

`pia-wg` writes logs in JSON format to standard output. Important messages (`msg`):

| Message | Meaning |
|---|---|
| `kill switch installed` | The nftables table is in place. |
| `tunnel configured` | The tunnel is open. The log shows the region, the server, and the endpoint. |
| `tunnel unhealthy, rebuilding` | The handshake check failed. `pia-wg` replaces the tunnel. The field `reason` gives the cause. |
| `connect failed` | An attempt failed. The field `err` gives the cause, and `retry_in` gives the time to the next attempt. If `err` is `PIA rejected the username or password`, the credentials are not correct, and the next attempt is after 10 minutes. |
