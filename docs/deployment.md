# Deployment

- [NetBird objects](#netbird-objects)
- [One region with Docker Compose](#one-region-with-docker-compose)
- [Many regions on one host](#many-regions-on-one-host)
- [Kubernetes](#kubernetes)
- [Update](#update)
- [Remove an exit node](#remove-an-exit-node)

## NetBird objects

Each exit node needs three objects in NetBird:

| Object | Value | Purpose |
|---|---|---|
| Peer group | The name of the exit node, for example `pia-us-east` | Contains the routing peer of the exit node. |
| Setup key | Reusable, ephemeral, auto-group: the peer group | Adds the `netbird` container to the peer group. |
| Network route | `0.0.0.0/0`, peer group: the peer group, distribution group: your devices | Makes the exit node available to your devices. |

The script `scripts/netbird-exit.sh` makes the three objects. It needs `curl` and `jq`.

```sh
export NB_API_URL=https://netbird.example.com   # NetBird Cloud: https://api.netbird.io
export NB_TOKEN=nbp_xxxxxxxx
scripts/netbird-exit.sh <exit-name> <distribution-group> ["Description"]
```

| Argument | Description |
|---|---|
| `<exit-name>` | The name of the exit node, for example `pia-us-east`. The script uses this name for the peer group, the route, and the setup key. |
| `<distribution-group>` | An existing NetBird group. The devices in this group can use the exit node. |
| `"Description"` | Optional. The text that the NetBird app shows for the exit node. |

The script shows the setup key on standard output. NetBird shows the key one time only. If the group or the route is already there, the script does not change it.

Important data about the objects:

- **The route uses the peer group, not one peer.** When a container restarts, it can register as a new peer. The new peer is in the peer group, so it gets the route automatically.
- **The setup key is ephemeral.** NetBird removes an ephemeral peer after it is offline for approximately 10 minutes. Old peers do not collect in your peer list.
- **Auto Apply is off.** Your devices do not change to the exit node automatically. You select the exit node in the NetBird app.
- **Access policy.** Your access policies must let the distribution group connect to the peer group. The default `All` policy does this.

## One region with Docker Compose

The directory [`deploy/compose`](../deploy/compose/compose.yaml) has an example for one region. For the procedure, refer to the [Quick start](../README.md#quick-start-docker-compose).

The example configures these items:

- `pia-wg` has the capability `NET_ADMIN` and these sysctls: `net.ipv4.ip_forward=1`, `net.ipv4.conf.all.rp_filter=2`, and `net.ipv4.conf.default.rp_filter=2`.
- `netbird` uses `network_mode: service:pia-wg`. Thus `wt0` and `pia0` are in the same network namespace.
- `netbird` starts only after `pia-wg` is healthy. The health check of `pia-wg` is the [`/readyz`](configuration.md#health-and-metrics) endpoint.
- The credentials are Docker secrets that come from files.

## Many regions on one host

The directory [`deploy/compose-multi`](../deploy/compose-multi/compose.yaml) has an example for four regions on one host. All instances use one set of PIA credentials.

Each instance can use a different provider. For example, one instance can use PIA and one can use Mullvad. For the settings of each provider, refer to [Providers](providers.md) and the comments in [`deploy/compose/compose.yaml`](../deploy/compose/compose.yaml). A Mullvad or IVPN instance with an account number needs its own volume at `STATE_DIR`.

1. Copy the example to a new directory:

   ```sh
   cp -r deploy/compose-multi pia-exit
   cd pia-exit
   ```

2. Make one set of NetBird objects for each exit node. Write each setup key to a file:

   ```sh
   mkdir -p secrets
   chmod 700 secrets
   for exit in pia-us-east pia-us-streaming pia-ca-ontario pia-uk; do
     scripts/netbird-exit.sh "$exit" personal > "secrets/nb_$exit"
   done
   ```

3. Put your PIA credentials into files:

   ```sh
   printf '%s' 'p1234567' > secrets/pia_username
   printf '%s' 'password' > secrets/pia_password
   chmod 600 secrets/*
   ```

4. In `compose.yaml`, set `NB_MANAGEMENT_URL`. Change the regions, or remove the pairs of services that you do not need.

5. Start the containers:

   ```sh
   docker compose up -d
   ```

6. Make sure that all `pia-*` services are healthy:

   ```sh
   docker compose ps
   ```

Each instance uses approximately 12 MB of memory for `pia-wg` and 45 MB for `netbird`. A small VPS can run many instances.

> **Note:** Some VPS providers have a stateless firewall in front of the host. This firewall can stop the UDP replies from the VPN server. Refer to [Troubleshooting](troubleshooting.md#the-tunnel-does-not-start).

## Kubernetes

The directory [`deploy/kubernetes`](../deploy/kubernetes) has a namespace and one Deployment for one region. `pia-wg` is a [native sidecar](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/). Thus the `netbird` container starts only after the tunnel is ready. Native sidecars need Kubernetes 1.29 or later.

1. Make the namespace:

   ```sh
   kubectl apply -f deploy/kubernetes/namespace.yaml
   ```

2. Make the Secret for the PIA credentials:

   ```sh
   kubectl -n pia-exit create secret generic pia-credentials \
     --from-literal=username=p1234567 \
     --from-literal=password='password'
   ```

3. Make the Secret for the NetBird setup key:

   ```sh
   kubectl -n pia-exit create secret generic pia-us-east-netbird \
     --from-literal=setup-key='SETUP-KEY'
   ```

4. In `deployment.yaml`, set `NB_MANAGEMENT_URL`.

5. Apply the manifests:

   ```sh
   kubectl apply -k deploy/kubernetes
   ```

To add a region, copy the Deployment. In the copy, change the name, the labels, `PIA_REGION`, `NB_HOSTNAME`, and the name of the setup key Secret.

For Mullvad or IVPN on Kubernetes, use a key from the configuration generator of the provider, not the account number. A pod has no persistent `STATE_DIR` by default. Refer to [Keys and devices](providers.md#keys-and-devices) and the comments in `deployment.yaml`.

> **Caution:** Keep `replicas: 1`. Each Deployment is one NetBird peer. Two replicas make two peers for the same exit node.

The namespace has the Pod Security level `privileged`. `pia-wg` must be privileged to change the network configuration of the pod.

## Update

Docker Compose:

```sh
docker compose pull
docker compose up -d
```

Kubernetes: change the image tag in `deployment.yaml`, and then apply the manifests again.

The image tags are:

| Tag | Contents |
|---|---|
| `0.1.0` | One release. This tag does not change. |
| `0.1` | The latest patch release of 0.1. |
| `edge` | The latest commit on `main`. Do not use this tag in production. |

## Remove an exit node

1. Stop and remove the containers of the exit node.
2. In NetBird, remove the route, the setup key, and the peer group of the exit node.
