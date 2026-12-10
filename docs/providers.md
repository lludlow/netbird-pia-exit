# Providers

`pia-wg` supports these VPN providers. Set `VPN_PROVIDER` to the value in the first column.

| `VPN_PROVIDER` | Provider | Server selection | Key | Account needs |
|---|---|---|---|---|
| `pia` (default) | [Private Internet Access](https://www.privateinternetaccess.com) | Automatic, by region | New key for each connection | Username and password |
| `mullvad` | [Mullvad VPN](https://mullvad.net) | Automatic, by country, city, or relay | One key for each exit node | Account number, or a key from the config generator |
| `ivpn` | [IVPN](https://www.ivpn.net) | Automatic, by country, gateway, or server | One key for each exit node | Account ID, or a key from the config generator |
| `proton` | [Proton VPN](https://protonvpn.com) | From your WireGuard config files | From the config files | WireGuard config files |
| `airvpn` | [AirVPN](https://airvpn.org) | From your WireGuard config files | From the config files | WireGuard config files |
| `wireguard` | Any WireGuard server | From your WireGuard config files | From the config files | WireGuard config files |

All providers use the same kill switch, routing, and health checks. Refer to [How it works](how-it-works.md).

- [PIA](#pia)
- [Mullvad](#mullvad)
- [IVPN](#ivpn)
- [Proton VPN, AirVPN, and other WireGuard servers](#proton-vpn-airvpn-and-other-wireguard-servers)
- [Keys and devices](#keys-and-devices)

## PIA

| Variable | Description |
|---|---|
| `PIA_REGION` | The ID of the region, for example `us-streaming`. |
| `PIA_USERNAME` or `PIA_USERNAME_FILE` | The PIA username, for example `p1234567`. |
| `PIA_PASSWORD` or `PIA_PASSWORD_FILE` | The PIA password. |

To show the regions:

```sh
docker run --rm ghcr.io/lludlow/pia-wg:0.1 locations -filter streaming
```

## Mullvad

| Variable | Description |
|---|---|
| `MULLVAD_LOCATION` | One or more locations, separated by commas. A location is a country code (`se`), a city code (`se-got`), or a relay hostname (`se-got-wg-001`). |
| `MULLVAD_ACCOUNT` or `MULLVAD_ACCOUNT_FILE` | The account number. Spaces are ignored. |
| `MULLVAD_PRIVATE_KEY` or `MULLVAD_PRIVATE_KEY_FILE` | A private key from the Mullvad [WireGuard configuration generator](https://mullvad.net/account/wireguard-config). Use this or the account number, not both. |
| `MULLVAD_ADDRESS` | The `Address` line from the same generated config, for example `10.64.12.34/32`. Necessary with `MULLVAD_PRIVATE_KEY`. |
| `MULLVAD_OWNED_ONLY` | If `true`, use only relays on servers that Mullvad owns. Default `false`. |

To show the locations:

```sh
docker run --rm -e VPN_PROVIDER=mullvad ghcr.io/lludlow/pia-wg:0.1 locations -filter sweden
```

`pia-wg` selects a random active relay in the location. The relay list comes from the public Mullvad API and does not need credentials.

With the account number, `pia-wg` registers a device on your account at the first start. Refer to [Keys and devices](#keys-and-devices).

## IVPN

| Variable | Description |
|---|---|
| `IVPN_LOCATION` | One or more locations, separated by commas. A location is a country code (`ch`), a gateway (`us-ny`), or a server (`ch1`). |
| `IVPN_ACCOUNT` or `IVPN_ACCOUNT_FILE` | The account ID, for example `i-XXXX-XXXX-XXXX`. |
| `IVPN_PRIVATE_KEY` or `IVPN_PRIVATE_KEY_FILE` | A private key from the IVPN WireGuard configuration generator in the client area. Use this or the account ID, not both. |
| `IVPN_ADDRESS` | The `Address` line from the same generated config. Necessary with `IVPN_PRIVATE_KEY`. |

To show the locations:

```sh
docker run --rm -e VPN_PROVIDER=ivpn ghcr.io/lludlow/pia-wg:0.1 locations
```

With the account ID, `pia-wg` opens a session on your account at the first start. Refer to [Keys and devices](#keys-and-devices).

If your IVPN account uses two-factor authentication, use `IVPN_PRIVATE_KEY`. An exit node cannot type a two-factor code.

## Proton VPN, AirVPN, and other WireGuard servers

These providers use standard WireGuard config files. `pia-wg` does not log in to the provider.

| Variable | Default | Description |
|---|---|---|
| `WG_CONFIG` | `/config/wireguard` | A `.conf` file, or a directory of `.conf` files. |

Each file is one server. When a tunnel fails, `pia-wg` uses the next file. Thus more files give more failover.

`pia-wg` uses these lines from each file:

| Section | Line | Use |
|---|---|---|
| `[Interface]` | `PrivateKey` | The key of the exit node. |
| `[Interface]` | `Address` | The IPv4 address. IPv6 addresses are ignored. |
| `[Peer]` | `PublicKey` | The key of the server. |
| `[Peer]` | `PresharedKey` | Optional. AirVPN configs have one. |
| `[Peer]` | `Endpoint` | The server address and port. A host name is resolved at each connection. |

`pia-wg` ignores `DNS`, `AllowedIPs`, and other `wg-quick` lines. It controls the routes and the kill switch itself.

### Proton VPN

1. Sign in to <https://account.protonvpn.com>.
2. Go to **Downloads** > **WireGuard configuration**.
3. Select the platform **Router** or **GNU/Linux**.
4. Download the configs for some servers in the country that you want.
5. Put the files in the `WG_CONFIG` directory.
6. Set `VPN_PROVIDER` to `proton`.

### AirVPN

1. Sign in to <https://airvpn.org>.
2. Open the **Config Generator** in the client area.
3. Select **Linux**, the protocol **WireGuard**, and the servers that you want.
4. Download the configs and put them in the `WG_CONFIG` directory.
5. Set `VPN_PROVIDER` to `airvpn`.

## Keys and devices

PIA accepts a new key for each connection. Mullvad and IVPN do not. They connect one long-lived key to one device (Mullvad) or one session (IVPN). Each account has a limited number of devices or sessions.

`pia-wg` gets the key in one of two ways:

| Method | Variables | State | Use when |
|---|---|---|---|
| Account number or ID | `MULLVAD_ACCOUNT`, `IVPN_ACCOUNT` | Necessary | You use Docker Compose with a volume. |
| Generated key | `MULLVAD_PRIVATE_KEY` and `MULLVAD_ADDRESS`, `IVPN_PRIVATE_KEY` and `IVPN_ADDRESS` | Not necessary | You use Kubernetes, or you do not want to give the account number to `pia-wg`. |

With the account number, `pia-wg` does these steps:

1. At the first start, it makes a key and registers it as a new device or session.
2. It saves the key in `STATE_DIR` (default `/var/lib/pia-wg`).
3. At each start after that, it uses the saved key.
4. If you removed the device on the provider website, it registers a new device.

Mount a volume at `STATE_DIR`. If the state is lost, each start uses one more device of your account. To prevent this, `pia-wg` does not register a device if it cannot save the key.

Each exit node uses one device or session. If you run four Mullvad exit nodes, they use four of the five devices of the account.

If the account has no free device or session, the log shows `connect failed` with the cause. Remove an old device on the provider website. `pia-wg` tries again after 10 minutes.
