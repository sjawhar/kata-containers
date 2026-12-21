#!/bin/sh
# Copyright (c) 2026 The Kata Containers community
# SPDX-License-Identifier: Apache-2.0
# Executed by the real kata-agent inside each test container.
set -eu
if ! printf 'stdout reopen: success\n' >/dev/stdout; then
    echo 'stdout reopen failed' >/evidence/failed
    exit 1
fi
exec >/evidence/log 2>&1
on_exit() {
    status=$?
    if [ "$status" -ne 0 ]; then echo "$status" >/evidence/failed; fi
}
trap on_exit EXIT

id
grep '^Groups:' /proc/self/status
if [ -n "${USERNS_EXPECT_GROUP:-}" ]; then
    grep -Eq "^Groups:[[:space:]]*${USERNS_EXPECT_GROUP}[[:space:]]*$" /proc/self/status
else
    grep -Eq '^Groups:[[:space:]]*$' /proc/self/status
fi
cat /proc/self/uid_map >/evidence/uid_map
cat /proc/self/gid_map >/evidence/gid_map
for ns in user ipc uts pid mnt; do
    readlink "/proc/self/ns/$ns" >"/evidence/$ns"
done
printf 'uid_map: '; cat /evidence/uid_map
printf 'gid_map: '; cat /evidence/gid_map
for ns in user ipc uts pid mnt; do printf '%s: ' "$ns"; cat "/evidence/$ns"; done

# BusyBox ash supports both soft and hard limit queries.
# shellcheck disable=SC3045
test "$(ulimit -Sn)" = 1048576
# shellcheck disable=SC3045
test "$(ulimit -Hn)" = 1048576
test -c /dev/net/tun
printf 'tun device: '; ls -l /dev/net/tun
exec 9<>/dev/net/tun
exec 9>&-
test -c /dev/fuse
exec 9<>/dev/fuse
exec 9>&-
echo 'tun and fuse: open succeeded'
grep -E ' /proc rw(,| )' /proc/self/mountinfo
grep -E ' /sys ro(,| )' /proc/self/mountinfo
grep ' /dev/mqueue ' /proc/self/mountinfo | grep ' - mqueue '
grep ' /dev/pts ' /proc/self/mountinfo | grep ' - devpts '
if grep -qE ' /proc/sys([ /]|$)' /proc/self/mountinfo; then
    echo 'ERROR: a separate /proc/sys mount would confound the write-denial check'
    exit 1
fi
if grep -qE ' /sys/fs/cgroup([ /]|$)' /proc/self/mountinfo; then
    echo 'ERROR: guest cgroup submount is visible'
    exit 1
fi

test "$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start)" = 0
groups=$(cat /proc/sys/net/ipv4/ping_group_range)
test -n "$groups"
printf 'network sysctls: '; cat /proc/sys/net/ipv4/ip_unprivileged_port_start /proc/sys/net/ipv4/ping_group_range

# Opening with write access is sufficient: do not change the host-global value.
test -r /proc/sys/kernel/core_pattern
cat /proc/sys/kernel/core_pattern >/evidence/core_pattern
if (exec 9>/proc/sys/kernel/core_pattern) 2>/evidence/core_pattern_denial; then
    echo 'ERROR: opening core_pattern for writing succeeded'
    exit 1
fi
printf 'core_pattern write denied: '; cat /evidence/core_pattern_denial

unshare -U -r -p -f --mount-proc true
unshare -U -r -n -m sh -c 'mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys'
echo 'nested sysfs: success'
echo 'nested unshare: success'
echo ready >/evidence/ready
# Keep the processes alive while the driver compares their namespace identities.
while [ ! -e /evidence/release ]; do sleep 1; done
