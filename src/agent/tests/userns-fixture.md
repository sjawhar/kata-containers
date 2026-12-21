# Sandbox user namespace tests

The direct rustjail fixture starts two containers with the Substrate UID and
GID mapping, shared IPC and UTS namespaces, new PID and mount namespaces,
network sysctls, and tun and fuse devices. It checks the namespace identities,
mounts, resource limit, device opens, nested proc and sysfs mounts, and denial
of a write-open on `core_pattern`. It primes the network sysctls before each
container so skipping their setup fails the test.

Run the fixture only in a disposable, privileged Docker container with private
network, PID, mount and cgroup namespaces. It changes mounts and two network
sysctls in that container. It needs rootful Docker, user namespaces, cgroup v2,
and no KVM. From the Kata checkout:

```bash
docker run --rm --init --privileged --userns=host --cgroupns=private \
  --ulimit nofile=1048576:1048576 --mount "type=bind,src=$PWD,dst=/source,readonly" \
  -e RUSTUP_TOOLCHAIN=1.99.1 rust:1.99.1-bookworm bash -c '
    set -euo pipefail
    apt-get update
    apt-get install -y --no-install-recommends busybox-static libseccomp-dev libclang-dev libssl-dev pkg-config protobuf-compiler util-linux
    mkdir /work
    tar -C /source --exclude=.git --exclude=.codegraph --exclude=target -cf - . | tar -C /work -xf -
    cd /work
    cargo build --locked -p rustjail --features seccomp --example userns_fixture
    USERNS_FIXTURE_BIN="$PWD/target/debug/examples/userns_fixture" \
      bash src/agent/rustjail/examples/userns-fixture-run.sh shared
  '
```

For the stock control, copy `userns_fixture.rs`, `userns-fixture-run.sh`,
`userns-fixture-probe.sh` and `userns-host-probe.sh` into a clean 4.4.0
checkout at their original paths and run the same command with `stock`
instead of `shared`. Stock must fail while joining the shared IPC namespace
with `EPERM`; a setup or build failure is not that control.

Run with `host` instead of `shared` to exercise a container without a user
namespace. Its sysfs is mounted normally, without the sandbox bind source.
Run with `nonroot` to check mapped UID 1000, supplementary GID 1234, and
stdio ownership before the user namespace join.

The direct fixture leaves `linux.resources` unset because the development
Docker cgroup rejects the agent's process migration with `EOPNOTSUPP`. It does
not test device-cgroup rules or a running microVM.

`src/agent/tests/userns-fixture-run.sh` runs a separate real-agent ttRPC test.
It checks that the sandbox persists one user namespace, that its IPC and UTS
namespaces are owned by it, that the UTS hostname is set, and that different UID
or GID mappings are rejected. It accepts the Docker cgroup failure after the
namespace setup. Run it from the checkout in the same isolated Docker setup
with Rust and the packages above installed.
