# netbird-pia-exit

[![CI](https://github.com/lludlow/netbird-pia-exit/actions/workflows/ci.yml/badge.svg)](https://github.com/lludlow/netbird-pia-exit/actions/workflows/ci.yml)
[![Image](https://github.com/lludlow/netbird-pia-exit/actions/workflows/image.yml/badge.svg)](https://github.com/lludlow/netbird-pia-exit/pkgs/container/pia-wg)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Use VPN provider locations as exit nodes in [NetBird](https://netbird.io). This is similar to the Mullvad exit nodes in Tailscale.

Supported providers:

| Provider | Setup |
|---|---|
| [Private Internet Access](https://www.privateinternetaccess.com) (PIA) | Username and password |
| [Mullvad VPN](https://mullvad.net) | Account number or generated key |
| [IVPN](https://www.ivpn.net) | Account ID or generated key |
| [Proton VPN](https://protonvpn.com) | WireGuard config files |
| [AirVPN](https://airvpn.org) | WireGuard config files |
| Any WireGuard server | WireGuard config files |

For the details of each provider, refer to [Providers](docs/providers.md).

Each instance connects to one location. You can run many instances, with the same provider or with different providers. Each instance shows as a different exit node in the NetBird app:

```
Exit node:  ( ) Home   (•) PIA US East   ( ) Mullvad Sweden   ( ) None
```

When you select an exit node, your other NetBird routes continue to operate. For example, traffic to your home LAN goes home, and all other traffic goes through the VPN.

## Components

Each instance has two containers. The two containers use the same network namespace.

| Container | Function |
|---|---|
| `pia-wg` (this project) | Keeps a WireGuard tunnel to the VPN provider open. Sends the traffic that comes from NetBird through the tunnel. Stops that traffic when the tunnel is down. |
| `netbird` | The official NetBird client, without changes. Connects the instance to your NetBird network as the routing peer of the exit node. |

```
your device ──NetBird──▶ ┌──────────────── one instance ─────────────────┐
                         │  wt0 (netbird) ──▶ pia0 (pia-wg) ─────────────┼──▶ VPN server ──▶ internet
                         │  kill switch: traffic from wt0 can go out     │
                         │  through pia0 only, never through the uplink  │
                         └───────────────────────────────────────────────┘
```

For more data, refer to [How it works](docs/how-it-works.md).

## Requirements

- A subscription with one of the [supported providers](docs/providers.md).
- A NetBird network (NetBird Cloud or self-hosted) and a NetBird personal access token.
- A Linux host with kernel 5.6 or later. The kernel must have WireGuard. All current distributions have it.
- Docker Compose, or Kubernetes 1.29 or later.
- The host must receive UDP replies from the WireGuard port of the VPN server. Some hosting providers have a firewall that stops these replies. Refer to [Troubleshooting](docs/troubleshooting.md#the-tunnel-does-not-start).

## Quick start (Docker Compose)

This procedure makes one PIA exit node. For other providers, refer to [Providers](docs/providers.md) and the comments in `deploy/compose/compose.yaml`. To make many exit nodes on one host, refer to [Deployment](docs/deployment.md#many-regions-on-one-host).

### Step 1: Select a region

1. Show the list of PIA regions:

   ```sh
   docker run --rm ghcr.io/lludlow/pia-wg:0.1 locations -filter streaming
   ```

   ```
   ID              NAME                            COUNTRY  SERVERS
   ca_ontario-so   CA Ontario Streaming Optimized  CA       3
   uk_2            UK Streaming Optimized          GB       3
   us-streaming    US East Streaming Optimized     US       2
   ```

2. Write down the ID of the region that you want.

### Step 2: Prepare NetBird

Each exit node needs a peer group, a route for `0.0.0.0/0`, and a setup key. The script `scripts/netbird-exit.sh` makes these three items.

1. Set the URL of your NetBird server and your personal access token:

   ```sh
   export NB_API_URL=https://netbird.example.com
   export NB_TOKEN=nbp_xxxxxxxx
   ```

2. Run the script. Give a name for the exit node and the group of devices that can use it:

   ```sh
   scripts/netbird-exit.sh pia-us-east personal "PIA US East"
   ```

3. Copy the setup key that the script shows. NetBird shows the key one time only.

For more data about the NetBird objects, refer to [Deployment](docs/deployment.md#netbird-objects).

### Step 3: Start the containers

1. Copy the Compose example to a new directory:

   ```sh
   cp -r deploy/compose pia-us-east
   cd pia-us-east
   ```

2. Put your credentials and the setup key into files:

   ```sh
   mkdir -p secrets
   chmod 700 secrets
   printf '%s' 'p1234567'  > secrets/pia_username
   printf '%s' 'password'  > secrets/pia_password
   printf '%s' 'SETUP-KEY' > secrets/nb_setup_key
   chmod 600 secrets/*
   ```

3. In `compose.yaml`, set `PIA_REGION`, `NB_MANAGEMENT_URL`, and `NB_HOSTNAME`.

4. Start the containers:

   ```sh
   docker compose up -d
   ```

5. Look at the log of `pia-wg`. Make sure that it shows `tunnel configured`:

   ```sh
   docker compose logs -f pia-wg
   ```

### Step 4: Test the exit node

1. On a device in the NetBird group, open the NetBird app.
2. Select the new exit node.
3. Open <https://ifconfig.co>. Make sure that it shows an IP address of the provider in the location that you selected.

## Documentation

| Document | Contents |
|---|---|
| [Providers](docs/providers.md) | Settings for each provider, keys and devices |
| [How it works](docs/how-it-works.md) | Server selection, keys, routing, kill switch, recovery, security |
| [Deployment](docs/deployment.md) | NetBird objects, Docker Compose, many regions on one host, Kubernetes |
| [Configuration](docs/configuration.md) | Environment variables, commands, health checks, metrics |
| [Troubleshooting](docs/troubleshooting.md) | Problems, causes, and corrective actions |
| [Contributing](CONTRIBUTING.md) | Build, tests, and the documentation style |

## Limitations

- One instance connects to one location. A NetBird peer can be the exit node for one route only.
- IPv4 only. The tunnel does not carry IPv6.
- No port forwarding. An exit node does not need it.
- Mullvad and IVPN use one device of your account for each exit node.
- `pia-wg` does not change DNS. Your devices use the DNS servers that NetBird gives them.

## License

[MIT](LICENSE). This project is not affiliated with NetBird or with any VPN provider.
