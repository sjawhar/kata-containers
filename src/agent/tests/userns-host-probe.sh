#!/bin/sh
# Copyright (c) 2026 The Kata Containers community
# SPDX-License-Identifier: Apache-2.0
set -eu
exec >/evidence/log 2>&1
on_exit() {
    status=$?
    if [ "$status" -ne 0 ]; then echo "$status" >/evidence/failed; fi
}
trap on_exit EXIT
id
for ns in user ipc uts pid mnt; do
    readlink "/proc/self/ns/$ns" >"/evidence/$ns"
done
grep -E ' /sys ro(,| ).* - sysfs sysfs ' /proc/self/mountinfo
echo 'host-user sysfs: success'
echo ready >/evidence/ready
while [ ! -e /evidence/release ]; do sleep 1; done
