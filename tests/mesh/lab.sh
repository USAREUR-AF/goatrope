#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
# SPDX-License-Identifier: Apache-2.0
# A throwaway lab for running goatrope over a real NetBird mesh: two KVM VMs (Ubuntu cloud
# image, amd64) joined by a self-hosted NetBird control plane (the upstream combined
# netbird-server: management, signal, relay and STUN in one container).
#
#   tests/mesh/lab.sh up        download, boot both VMs, start the control plane, join both
#   tests/mesh/lab.sh ssh a|b   a shell (or a command) on a VM
#   tests/mesh/lab.sh push      build goatrope (tools/build-bin.sh) and copy this tree to both VMs
#   tests/mesh/lab.sh test <phase>...  run tests/mesh/test_mesh.py on VM a (root); VM b is the remote
#   tests/mesh/lab.sh api METHOD /api/path [json]   the lab control plane's REST API, as the lab owner
#   tests/mesh/lab.sh status    the VMs, the container and each VM's NetBird status
#   tests/mesh/lab.sh down      stop and remove everything the lab made
#
#   LAB=<dir>        where the lab keeps its files (default ~/goatrope-mesh-lab)
#   UBUNTU=<v>       the cloud image version (default 26.04)
#   NETBIRD=<v>      the NetBird version, server image and client alike (default 0.70.4)
#
# Networking touches nothing on the host. Each VM has a user-mode NIC (QEMU's own NAT): it
# reaches the internet for packages, and the control plane at 10.0.2.2, which QEMU maps to the
# host's loopback, where the container's ports are published. A second NIC joins the two VMs
# on a private segment (a QEMU multicast socket on the loopback: 198.51.100.11 and .12/24), so
# NetBird connects them directly. No bridge, tap or route is added to the host, and the host's
# neighbor table sees none of it. Needs Linux with KVM, Docker, qemu-system-x86_64 and xorriso.
set -euo pipefail
lab="${LAB:-$HOME/goatrope-mesh-lab}"
ver="${UBUNTU:-26.04}"
nbv="${NETBIRD:-0.70.4}"
# ports on the host's loopback; the VMs see them at 10.0.2.2
http_port=18081 stun_port=13478
ssh_a=2377 ssh_b=2378
mcast=230.0.0.77:23777
container=goatrope-mesh-netbird
key="$lab/id_ed25519"
ssh_opts=(-i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)

port_of() { case "$1" in a) echo $ssh_a ;; b) echo $ssh_b ;; *) echo "no VM $1" >&2; exit 2 ;; esac; }
vm() { local p; p=$(port_of "$1"); shift; ssh "${ssh_opts[@]}" -p "$p" ubuntu@127.0.0.1 "$@"; }

seed() { # name, underlay address
    local n=$1 addr=$2 d="$lab/$1"
    mkdir -p "$d"
    cat > "$d/meta-data" <<EOF
instance-id: goatrope-mesh-$n
local-hostname: mesh-$n
EOF
    cat > "$d/user-data" <<EOF
#cloud-config
users:
  - name: ubuntu
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$key.pub")"]
package_update: true
packages: [wireguard-tools, tcpdump, iputils-arping, ethtool, jq, curl, python3, socat, conntrack]
write_files:
  - path: /etc/netplan/60-underlay.yaml
    permissions: "0600"
    content: |
      network:
        version: 2
        ethernets:
          underlay:
            match: {macaddress: "52:54:00:77:00:0$( [ "$n" = a ] && echo 2 || echo 4 )"}
            set-name: ul0
            addresses: [$addr/24]
runcmd:
  - [netplan, apply]
  - [sh, -c, "curl -fsSL https://github.com/netbirdio/netbird/releases/download/v$nbv/netbird_${nbv}_linux_amd64.tar.gz | tar -xz -C /usr/local/bin netbird"]
  - [/usr/local/bin/netbird, service, install]
  - [/usr/local/bin/netbird, service, start]
  - [touch, /root/ready]
EOF
    xorriso -as mkisofs -quiet -output "$d/seed.iso" -volid cidata -joliet -rock "$d/user-data" "$d/meta-data" 2>/dev/null
}

boot() { # name, ssh port, first MAC byte pair
    local n=$1 p=$2 d="$lab/$1"
    [ -f "$d/disk.qcow2" ] || qemu-img create -q -f qcow2 -F qcow2 -b "$lab/base.img" "$d/disk.qcow2" 20G
    qemu-system-x86_64 -name "goatrope-mesh-$n" -machine q35,accel=kvm -cpu host -smp 2 -m 2048 \
        -drive file="$d/disk.qcow2",if=virtio,format=qcow2 -drive file="$d/seed.iso",if=virtio,format=raw,readonly=on \
        -netdev user,id=out,"hostfwd=tcp:127.0.0.1:$p-:22" -device virtio-net-pci,netdev=out,mac="52:54:00:77:00:0$3" \
        -netdev socket,id=ul,mcast=$mcast,localaddr=127.0.0.1 -device virtio-net-pci,netdev=ul,mac=52:54:00:77:00:0$(($3 + 1)) \
        -display none -serial file:"$d/console.log" -pidfile "$d/qemu.pid" -daemonize
}

control_plane() {
    local d="$lab/netbird"
    mkdir -p "$d"
    [ -f "$d/config.yaml" ] || cat > "$d/config.yaml" <<EOF
server:
  listenAddress: ":$http_port"
  exposedAddress: "http://10.0.2.2:$http_port"
  stunPorts: [$stun_port]
  metricsPort: 19090
  healthcheckAddress: ":19000"
  logLevel: "info"
  logFile: "console"
  authSecret: "$(head -c 24 /dev/urandom | base64)"
  dataDir: "/var/lib/netbird"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "http://10.0.2.2:$http_port/oauth2"
    signKeyRefreshEnabled: true
    dashboardRedirectURIs: ["http://10.0.2.2:$http_port/nb-auth"]
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: "sqlite"
    encryptionKey: "$(head -c 32 /dev/urandom | base64)"
EOF
    docker rm -f "$container" >/dev/null 2>&1 || true
    docker run -d --name "$container" -p "127.0.0.1:$http_port:$http_port" -p "127.0.0.1:$stun_port:$stun_port/udp" \
        -v "$d/config.yaml:/etc/netbird/config.yaml:ro" -v "$container-data:/var/lib/netbird" "netbirdio/netbird-server:$nbv" --config /etc/netbird/config.yaml >/dev/null
}

running() { [ -f "$lab/$1/qemu.pid" ] && kill -0 "$(cat "$lab/$1/qemu.pid")" 2>/dev/null; }

wait_ssh() {
    for _ in $(seq 1 180); do vm "$1" test -f /root/ready 2>/dev/null && return 0; vm "$1" sudo test -f /root/ready 2>/dev/null && return 0; sleep 2; done
    echo "VM $1 did not come up; see $lab/$1/console.log" >&2
    return 1
}

# The lab's owner (a throwaway account in the lab's own identity provider) and the API as the
# owner, through tests/mesh/nbapi.py on VM a: the issuer's address is the VMs' view of the host.
owner="lab-owner@example.com"
api() { # METHOD path [json]
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    vm a "python3 - $http_port call $owner $(cat "$lab/owner-password") $1 $2 '${3:-}'" < "$here/nbapi.py"
}

setup_key() {
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ ! -s "$lab/owner-password" ]; then
        (umask 0077; printf '%s' "$(head -c 18 /dev/urandom | base64 | tr -d '/+=')aA1!" > "$lab/owner-password")
        vm a "python3 - $http_port setup $owner $(cat "$lab/owner-password")" < "$here/nbapi.py"
    fi
    api POST /api/setup-keys '{"name": "goatrope lab", "type": "reusable", "expires_in": 86400, "usage_limit": 0, "auto_groups": [], "ephemeral": false}' \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["key"])'
}

case "${1:-}" in
    up)
        mkdir -p "$lab"
        [ -f "$key" ] || ssh-keygen -q -t ed25519 -N "" -C goatrope-mesh-lab -f "$key"
        [ -f "$lab/base.img" ] || curl -fsSL -o "$lab/base.img" \
            "https://cloud-images.ubuntu.com/releases/$ver/release/ubuntu-$ver-server-cloudimg-amd64.img"
        control_plane
        seed a 198.51.100.11
        seed b 198.51.100.12
        running a || boot a $ssh_a 1
        running b || boot b $ssh_b 3
        wait_ssh a
        wait_ssh b
        sk="$lab/setup-key"
        [ -s "$sk" ] || setup_key > "$sk"
        for n in a b; do
            vm $n "sudo netbird up --management-url http://10.0.2.2:$http_port --setup-key $(cat "$sk") --hostname mesh-$n" >/dev/null
        done
        "$0" status
        ;;
    ssh) shift; n=$1; shift; vm "$n" "$@" ;;
    push)
        repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
        [ -x "$repo/bin/x86_64/goatrope" ] || GOATROPE_BUILD_IN_DOCKER=1 "$repo/tools/build-bin.sh" >/dev/null
        for n in a b; do
            vm $n "sudo rm -rf ~/goatrope && mkdir -p ~/goatrope"
            tar -C "$repo" --exclude=.git --exclude=target --exclude=test-results -cf - . | vm $n "tar -C ~/goatrope -xf -"
        done
        # VM a drives VM b over the underlay with the lab key
        vm a "mkdir -p ~/.ssh && cat > ~/.ssh/lab && chmod 600 ~/.ssh/lab" < "$key"
        # and calls the lab control plane's API as the lab owner (the policy phase)
        vm a "cat > ~/.ssh/lab-owner && chmod 600 ~/.ssh/lab-owner" < "$lab/owner-password"
        ;;
    test) shift; vm a "sudo GOATROPE_MESH_ENCAP=${GOATROPE_MESH_ENCAP:-gre} python3 -I ~/goatrope/tests/mesh/test_mesh.py $*" ;;
    api) shift; api "$@" ;;
    status)
        docker ps --filter "name=^$container\$" --format '{{.Names}} {{.Status}}'
        for n in a b; do
            pid=$(cat "$lab/$n/qemu.pid" 2>/dev/null || true)
            echo "VM $n: qemu ${pid:-none}"
            vm $n "sudo netbird status 2>&1 | grep -E 'Management|Signal|Relays|NetBird IP|Interface type|Peers count'; ip -br addr show wt0" 2>/dev/null || true
        done
        ;;
    down)
        for n in a b; do
            pid=$(cat "$lab/$n/qemu.pid" 2>/dev/null || true)
            [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
        done
        docker rm -f "$container" >/dev/null 2>&1 || true
        docker volume rm "$container-data" >/dev/null 2>&1 || true
        sleep 2
        rm -rf "$lab"
        ;;
    *) sed -n '5,10p' "$0"; exit 2 ;;
esac
