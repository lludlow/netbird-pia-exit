#!/usr/bin/env bash
# Create the NetBird side of one PIA exit node:
#   - a peer group for the exit's routing peer (e.g. pia-us-michigan)
#   - a reusable, ephemeral setup key that puts new peers in that group
#   - a 0.0.0.0/0 exit route served by that group, offered to your devices
#
# The route targets the group, not a peer, so a restarted pod that registers
# as a new peer picks the route up automatically. Ephemeral peers that stay
# offline are removed by NetBird after about 10 minutes.
#
# Usage:
#   NB_API_URL=https://netbird.example.com NB_TOKEN=... \
#     scripts/netbird-exit.sh <name> <distribution-group> ["Description"]
#
#   <name>                 short exit name, e.g. pia-us-michigan
#   <distribution-group>   existing group whose peers may use the exit
#
# Prints the setup key on stdout (only shown once by NetBird).
# Auto Apply is off: devices see the exit as a choice in the NetBird app.
set -euo pipefail

name=${1:?exit name, e.g. pia-us-michigan}
dist=${2:?distribution group name, e.g. personal}
desc=${3:-"PIA exit $name"}
: "${NB_API_URL:?set NB_API_URL, e.g. https://netbird.example.com}"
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
