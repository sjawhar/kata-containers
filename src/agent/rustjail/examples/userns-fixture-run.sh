#!/bin/bash
# Copyright (c) 2026 The Kata Containers community
# SPDX-License-Identifier: Apache-2.0
# Run inside an isolated privileged Docker container, never on the host.
set -euo pipefail
if [ "$(id -u)" != 0 ] || [ ! -f /.dockerenv ]; then
    echo 'Requires a disposable privileged Docker container.' >&2
    exit 1
fi
mode=${1:?expected stock, shared, nonroot, or host}
case "$mode" in stock|shared|nonroot|host) ;; *) echo 'invalid fixture mode' >&2; exit 1 ;; esac
mount --make-rprivate /
mount -t proc -o nosuid,nodev,noexec proc /proc
mkdir -p /dev/net
mount -t tmpfs -o mode=755 tmpfs /dev/net
mknod -m 666 /dev/net/tun c 10 200
if [ ! -e /dev/fuse ]; then mknod -m 666 /dev/fuse c 10 229; fi
base=$(mktemp -d /tmp/kata-rustjail.XXXXXX)
chmod 0755 "$base"
mkdir "$base/signal"
chmod 0777 "$base/signal"
for name in one two; do
    root="$base/$name"
    mkdir -p "$root/bin" "$root/proc" "$root/sys" "$root/dev" "$root/evidence"
    cp /bin/busybox "$root/bin/busybox"
    for tool in sh cat readlink grep ls sleep true id mount; do ln -s busybox "$root/bin/$tool"; done
    cp -L /usr/bin/unshare "$root/bin/unshare"
    ldd /usr/bin/unshare | while read -r first _second third _rest; do
        case "$first" in /*) library=$first ;; *) library=$third ;; esac
        case "$library" in /*) cp -L --parents "$library" "$root" ;; esac
    done
    cp src/agent/tests/userns-fixture-probe.sh "$root/probe.sh"
    cp src/agent/tests/userns-host-probe.sh "$root/host-probe.sh"
    chown -R 65536:65536 "$root"
    if [ "$mode" = nonroot ]; then chmod 0777 "$root/evidence"; fi
done
export READY="$base/signal/ready"
if [ "$mode" = stock ] || [ "$mode" = host ]; then
    unshare -i -u sh -c 'echo ready > "$READY"; exec sleep 600' &
else
    unshare --user --map-users=0:65536:4294836224 --map-groups=0:65536:4294836224 \
        --setgroups=allow --ipc --uts --setuid=0 --setgid=0 \
        sh -c 'echo ready > "$READY"; exec sleep 600' &
fi
holder=$!
cleanup() {
    kill "$holder" 2>/dev/null || true
    wait "$holder" 2>/dev/null || true
}
trap cleanup EXIT
for _ in {1..100}; do
    [ -f "$READY" ] && break
    kill -0 "$holder"
    sleep 0.1
done
test -f "$READY"
export USERNS_FIXTURE_ROOT="$base"
export USERNS_FIXTURE_MODE="$mode"
if [ "$mode" = nonroot ]; then
    export USERNS_FIXTURE_UID=1000 USERNS_FIXTURE_GROUP=1234
fi
export USERNS_FIXTURE_IPC="/proc/$holder/ns/ipc"
export USERNS_FIXTURE_UTS="/proc/$holder/ns/uts"
if [ "$mode" = shared ] || [ "$mode" = nonroot ]; then
    mkdir "$base/sandbox-ns"
    for ns in user ipc uts; do
        touch "$base/sandbox-ns/$ns"
        mount --bind "/proc/$holder/ns/$ns" "$base/sandbox-ns/$ns"
    done
    mkdir "$base/sandbox-ns/user-sysfs"
    mount --bind /sys "$base/sandbox-ns/user-sysfs"
    mount -o remount,bind,ro,nosuid,nodev,noexec "$base/sandbox-ns/user-sysfs"
    export USERNS_FIXTURE_USER="$base/sandbox-ns/user"
    export USERNS_FIXTURE_IPC="$base/sandbox-ns/ipc"
    export USERNS_FIXTURE_UTS="$base/sandbox-ns/uts"
    cat "/proc/$holder/uid_map" "/proc/$holder/gid_map"
fi
exec_target=${USERNS_FIXTURE_BIN:?set USERNS_FIXTURE_BIN to the compiled driver}
exec_target=$(realpath -- "$exec_target")
cd /
"$exec_target"
