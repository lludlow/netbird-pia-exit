# Troubleshooting

- [The container does not start](#the-container-does-not-start)
- [The tunnel does not start](#the-tunnel-does-not-start)
- [The login fails](#the-login-fails)
- [Mullvad or IVPN has no free device](#mullvad-or-ivpn-has-no-free-device)
- [The WireGuard config files are not accepted](#the-wireguard-config-files-are-not-accepted)
- [The exit node is not in the NetBird app](#the-exit-node-is-not-in-the-netbird-app)
- [The exit node is selected, but there is no internet](#the-exit-node-is-selected-but-there-is-no-internet)
- [Useful commands](#useful-commands)

## The container does not start

| Log message | Cause | Corrective action |
|---|---|---|
| `the kernel has no WireGuard support` | The host kernel does not have WireGuard. | Load the `wireguard` kernel module, or use Linux 5.6 or later. |
| `nft: ... Operation not permitted` | The container does not have the necessary permissions. | Docker: add the capability `NET_ADMIN`. Kubernetes: make the `pia-wg` container privileged. |
| `pia-wg: ... is required`, `... must be ...` | An environment variable is missing or not correct. | Correct the variables that the message shows. Refer to [Configuration](configuration.md#environment-variables). |

## The tunnel does not start

**Symptom:** The log shows `tunnel configured`, and then `tunnel unhealthy, rebuilding` with `no handshake ... after 45s`. This occurs again for each server. `wg show pia0` shows `0 B received`.

**Cause:** The UDP replies from the VPN server do not get to the host. The servers send replies from their WireGuard port to a random port on your host.

| Provider | WireGuard port |
|---|---|
| PIA | 1337 |
| Mullvad | 51820 |
| IVPN | 58237 |
| Proton VPN, AirVPN, WireGuard | The port in the `Endpoint` line of the config file |

**Corrective action:**

1. Make sure that the host sends packets to the server and gets no replies. On the host, run this command for 30 seconds. Use the port of your provider:

   ```sh
   sudo tcpdump -ni <wan-interface> udp port 1337
   ```

   If you see only packets from your host to the port, a firewall stops the replies.

2. Find the firewall that stops the replies. Examine these items:

   - **Stateless provider firewalls.** Some VPS providers (for example, the OVHcloud Edge Network Firewall) and some cloud security groups do not keep a record of outbound connections. Add a rule that accepts inbound UDP with the WireGuard port as the **source** port and any destination port.
   - **The host firewall.** Make sure that it accepts replies to outbound UDP (`ct state established,related accept`).

3. Wait a few minutes after you change a provider firewall. Some providers apply changes slowly.

**Symptom:** All servers in one location fail, but other locations operate.

**Cause:** Some ISPs have a bad route to some VPN networks.

**Corrective action:**

1. For PIA, test the connection to one server of the region from the host:

   ```sh
   nc -vz <server-ip> 1337
   ```

   To find the server IP addresses, look at the `pia-wg` log. For the other providers, use `tcpdump` as in the procedure above.

2. Do the same test from a different network.
3. If the test passes from the different network only, run the exit node for that location on a different host, for example a VPS.

## The login fails

**Symptom:** The log shows `connect failed` with one of these messages:

| Message | Corrective action |
|---|---|
| `PIA rejected the username or password` | Make sure that the username has the format `p1234567`. Make sure that you can log in to the PIA website with the same credentials. |
| `Mullvad rejected the account number` | Make sure that the account number has 16 digits. Make sure that the account has time left. |
| `IVPN rejected the account ID` | Make sure that the account ID has the format `i-XXXX-XXXX-XXXX`. |
| `the IVPN account is not active` | Make sure that the subscription is paid. |
| `IVPN asks for a captcha or a two-factor code` | Use `IVPN_PRIVATE_KEY` and `IVPN_ADDRESS`. Refer to [IVPN](providers.md#ivpn). |

**Corrective action:**

1. Do the corrective action in the table.
2. Make sure that the credential files do not contain an extra line break. Use `printf '%s'` to write the files, not `echo`.
3. Restart the container. Do not restart it many times. Some providers lock an account after many failed logins.

## Mullvad or IVPN has no free device

**Symptom:** The log shows `connect failed` with `no free device slot` or `no free session slot`.

**Cause:** Each exit node uses one device (Mullvad) or session (IVPN). The account has no free device or session. This also occurs when the state volume was lost, and old exit nodes are still registered.

**Corrective action:**

1. Sign in to the provider website.
2. Remove the devices or sessions that you do not use. `pia-wg` devices have names that the provider selected.
3. Make sure that a volume is mounted at `STATE_DIR`. Refer to [Keys and devices](providers.md#keys-and-devices).
4. Wait 10 minutes, or restart the container.

## The WireGuard config files are not accepted

**Symptom:** The log shows `connect failed` with `WG_CONFIG`, `no .conf files`, or a line number.

**Corrective action:**

1. Make sure that `WG_CONFIG` is the path in the container, not on the host.
2. Make sure that the file names end with `.conf`.
3. Make sure that each file has one `[Interface]` with `PrivateKey` and an IPv4 `Address`, and one `[Peer]` with `PublicKey` and `Endpoint`.
4. If the message shows a line number, correct that line. The message does not show the value, because it can be a key.

## The exit node is not in the NetBird app

**Corrective action:**

1. Make sure that the `netbird` container is connected:

   ```sh
   docker compose exec netbird netbird status
   ```

   The output must show `Management: Connected`.

2. In the NetBird dashboard, make sure that the peer is in the peer group of the exit node.
3. Make sure that the route of the exit node is enabled, and that its distribution group contains your device.
4. On your device, disconnect NetBird and connect it again.

## The exit node is selected, but there is no internet

**Corrective action:**

1. Make sure that `pia-wg` is ready:

   ```sh
   docker compose exec pia-wg wget -qO- http://127.0.0.1:9586/readyz
   ```

   The output must be `ok`.

2. Make sure that an access policy lets your device connect to the peer group of the exit node.
3. Make sure that your device can resolve DNS names. `pia-wg` does not supply DNS. Your device must use a DNS server that it can get to through NetBird or through the exit node.

## Useful commands

| Purpose | Command |
|---|---|
| Show the tunnel status | `docker compose exec pia-wg wg show` |
| Show the kill switch | `docker compose exec pia-wg nft list table inet pia_wg` |
| Show the policy rule | `docker compose exec pia-wg ip rule` |
| Show the exit route | `docker compose exec pia-wg ip route show table 20553` |
| Show the public IP address of the tunnel | `docker run --rm --network container:<pia-wg-container> curlimages/curl -s --interface pia0 https://ifconfig.co` |
| Show the NetBird status | `docker compose exec netbird netbird status -d` |
