#!/usr/bin/env bash
# Make the NetBird objects for one PIA exit node:
#   - A peer group for the routing peer of the exit node.
#   - A route for 0.0.0.0/0. The peer group is the routing peer.
#     The distribution group is the group of your devices.
#   - A reusable, ephemeral setup key. It adds new peers to the peer group.
#
# The route uses the peer group, not one peer. Thus a container that
# registers again as a new peer gets the route automatically.
# Auto Apply is off. You select the exit node in the NetBird app.
#
# Usage:
#   NB_API_URL=https://netbird.example.com NB_TOKEN=nbp_xxxxxxxx \
#     scripts/netbird-exit.sh <name> <distribution-group> ["Description"]
#
#   <name>                 The name of the exit node, for example pia-us-east.
#   <distribution-group>   An existing group. Its devices can use the exit node.
#
# The script writes the setup key to standard output.
# NetBird shows the key one time only.
# Documentation: https://github.com/lludlow/netbird-pia-exit/blob/main/docs/deployment.md
set -euo pipefail

name=${1:?exit name, for example pia-us-east}
dist=${2:?distribution group, for example personal}
desc=${3:-"PIA exit $name"}
: "${NB_API_URL:?set NB_API_URL, for example https://netbird.example.com}"
: "${NB_TOKEN:?set NB_TOKEN to a NetBird personal access token}"

api() {
	local method=$1 path=$2 body=${3:-}
	local args=(-fsS -X "$method" -H "Authorization: Token $NB_TOKEN" -H "Accept: application/json")
	[[ -n $body ]] && args+=(-H "Content-Type: application/json" --data "$body")
	curl "${args[@]}" "${NB_API_URL%/}/api$path"
}

group_id() {
	api GET /groups | jq -r --arg n "$1" '.[] | select(.name == $n) | .id' | head -1
}

ensure_group() {
	local id
	id=$(group_id "$1")
	if [[ -z $id ]]; then
		id=$(api POST /groups "$(jq -nc --arg n "$1" '{name: $n}')" | jq -r .id)
		echo "created group $1 ($id)" >&2
	fi
	echo "$id"
}

dist_id=$(group_id "$dist")
[[ -n $dist_id ]] || { echo "distribution group '$dist' does not exist" >&2; exit 1; }
peer_group=$(ensure_group "$name")

if api GET /routes | jq -e --arg n "$name" '.[] | select(.network_id == $n)' >/dev/null; then
	echo "route $name already exists, leaving it as is" >&2
else
	api POST /routes "$(jq -nc --arg n "$name" --arg d "$desc" --arg pg "$peer_group" --arg g "$dist_id" '{
		description: $d, network_id: $n, enabled: true,
		network: "0.0.0.0/0", peer_groups: [$pg], groups: [$g],
		metric: 9999, masquerade: true, keep_route: false, skip_auto_apply: true
	}')" >/dev/null
	echo "created exit route $name for group $dist" >&2
fi

api POST /setup-keys "$(jq -nc --arg n "$name" --arg pg "$peer_group" '{
	name: $n, type: "reusable", expires_in: 0, auto_groups: [$pg],
	usage_limit: 0, ephemeral: true
}')" | jq -r .key
