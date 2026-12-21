// Copyright (c) 2026 The Kata Containers community
// SPDX-License-Identifier: Apache-2.0
//
// This is deliberately an external integration test: rustjail re-executes the
// real kata-agent binary with `init`, and the requests go through its ttRPC API.
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use oci_spec::runtime::Spec;
use protobuf::MessageField;
use protocols::agent::{
    CreateContainerRequest, CreateSandboxRequest, DestroySandboxRequest, RemoveContainerRequest,
    StartContainerRequest, WaitProcessRequest,
};
use protocols::agent_ttrpc_async::AgentServiceClient;
use serde_json::json;
use ttrpc::asynchronous::Client;
use ttrpc::context;

const TIMEOUT: Duration = Duration::from_secs(45);

struct Agent(Child);
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ctx() -> context::Context {
    context::with_timeout(TIMEOUT.as_nanos() as i64)
}

fn spec(root: &Path, uid_host: u32, gid_host: u32) -> Spec {
    let caps = [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FSETID",
        "CAP_FOWNER",
        "CAP_MKNOD",
        "CAP_NET_RAW",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETFCAP",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT",
        "CAP_KILL",
        "CAP_AUDIT_WRITE",
    ];
    serde_json::from_value(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": {"uid": 0, "gid": 0},
            "args": ["/bin/sh", "/probe.sh"],
            "env": ["PATH=/bin:/usr/bin", "HOME=/"],
            "cwd": "/",
            "capabilities": {"bounding": caps, "effective": caps, "permitted": caps},
            "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1048576, "soft": 1048576}],
            "noNewPrivileges": false
        },
        "root": {"path": root, "readonly": false},
        "mounts": [
            {"destination":"/proc", "type":"proc", "source":"proc", "options":["nosuid","noexec","nodev"]},
            {"destination":"/dev", "type":"tmpfs", "source":"tmpfs", "options":["nosuid","strictatime","mode=755","size=65536k"]},
            {"destination":"/dev/pts", "type":"devpts", "source":"devpts", "options":["nosuid","noexec","newinstance","ptmxmode=0666","mode=0620","gid=5"]},
            {"destination":"/dev/shm", "type":"tmpfs", "source":"shm", "options":["nosuid","noexec","nodev","mode=1777","size=65536k"]},
            {"destination":"/dev/mqueue", "type":"mqueue", "source":"mqueue", "options":["nosuid","noexec","nodev"]},
            {"destination":"/sys", "type":"sysfs", "source":"sysfs", "options":["nosuid","noexec","nodev","ro"]}
        ],
        "linux": {
            "uidMappings": [{"containerID": 0, "hostID": uid_host, "size": 4294836224u64}],
            "gidMappings": [{"containerID": 0, "hostID": gid_host, "size": 4294836224u64}],
            "namespaces": [
                {"type":"pid"}, {"type":"ipc"}, {"type":"uts"},
                {"type":"mount"}, {"type":"user"}
            ],
            "devices": [
                {"path":"/dev/net/tun", "type":"c", "major":10, "minor":200, "fileMode":438, "uid":0, "gid":0},
                {"path":"/dev/fuse", "type":"c", "major":10, "minor":229, "fileMode":438, "uid":0, "gid":0}
            ],
            "sysctl": {
                "net.ipv4.ip_unprivileged_port_start": "0",
                "net.ipv4.ping_group_range": "0 2147483647"
            }
        }
    })).expect("invalid OCI fixture")
}

fn request(root: &Path, cid: &str, uid_host: u32, gid_host: u32) -> CreateContainerRequest {
    CreateContainerRequest {
        container_id: cid.to_string(),
        OCI: MessageField::some(spec(root, uid_host, gid_host).into()),
        ..Default::default()
    }
}

fn read(root: &Path, name: &str) -> String {
    fs::read_to_string(root.join("evidence").join(name))
        .unwrap_or_else(|e| panic!("reading {name} in {}: {e}", root.display()))
}

async fn wait_ready(root: &Path) {
    let start = Instant::now();
    loop {
        let evidence = root.join("evidence");
        if evidence.join("ready").exists() {
            return;
        }
        if evidence.join("failed").exists() || start.elapsed() > TIMEOUT {
            let log = fs::read_to_string(evidence.join("log")).unwrap_or_default();
            panic!(
                "container probe did not become ready in {}:\n{log}",
                root.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn assert_map(root: &Path, name: &str) {
    let map = read(root, name);
    let fields: Vec<&str> = map.split_whitespace().collect();
    assert_eq!(fields, ["0", "65536", "4294836224"], "{name}: {map}");
}

fn prime_network_sysctls() {
    // This is the Docker container's private network namespace, not the host's.
    // Set different values before each CreateContainer so a skipped write fails.
    fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "1024")
        .expect("prime ip_unprivileged_port_start");
    fs::write("/proc/sys/net/ipv4/ping_group_range", "1 1").expect("prime ping_group_range");
}

async fn mismatch(client: &AgentServiceClient, root: &Path, cid: &str, uid: u32, gid: u32) {
    let result = client
        .create_container(ctx(), &request(root, cid, uid, gid))
        .await;
    let err = result.expect_err("agent accepted a different mapping in the same sandbox");
    let message = format!("{err:?}").to_lowercase();
    assert!(
        message.contains("mapping")
            && (message.contains("mismatch")
                || message.contains("differ")
                || message.contains("conflict")),
        "mapping mismatch failed for an unrelated reason: {:?}",
        err
    );
    println!("{cid}: rejected incompatible mapping: {err:?}");
}

async fn start_agent(base: &Path) -> (Agent, AgentServiceClient) {
    let socket = base.join("agent.sock");
    let config = base.join("agent.toml");
    fs::write(&config, "guest_components_procs = \"none\"\n").unwrap();
    let address = format!("unix://{}", socket.display());
    let mut command = Command::new(env!("CARGO_BIN_EXE_kata-agent"));
    command
        .args(["--config", config.to_str().unwrap()])
        .env("KATA_AGENT_SERVER_ADDR", &address)
        .env("KATA_AGENT_LOG_LEVEL", "debug");
    // The child must raise its hard limit before entering the user namespace.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 65536,
                rlim_max: 65536,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut agent = Agent(command.spawn().expect("start kata-agent"));

    let start = Instant::now();
    let transport = loop {
        match Client::connect(&address).await {
            Ok(client) => break client,
            Err(e) => {
                if let Some(status) = agent.0.try_wait().unwrap() {
                    panic!("kata-agent exited before listening: {}; {:?}", status, e);
                }
                if start.elapsed() > TIMEOUT {
                    panic!("agent did not listen: {:?}", e);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let client = AgentServiceClient::new(transport);
    client
        .create_sandbox(
            ctx(),
            &CreateSandboxRequest {
                sandbox_id: "fixture".into(),
                hostname: "fixture-sandbox".into(),
                ..Default::default()
            },
        )
        .await
        .expect("CreateSandbox");
    (agent, client)
}

#[tokio::test]
#[ignore = "requires the privileged, isolated Docker environment in userns-fixture-run.sh"]
async fn create_container_shares_sandbox_user_namespace() {
    let host_core_pattern =
        fs::read_to_string("/proc/sys/kernel/core_pattern").expect("read core_pattern");
    let host_user_ns = fs::read_link("/proc/self/ns/user").expect("read agent-side user namespace");
    let base = PathBuf::from(std::env::var_os("USERNS_FIXTURE_ROOT").expect("USERNS_FIXTURE_ROOT"));
    let (_agent, client) = start_agent(&base).await;

    let roots = [base.join("one"), base.join("two")];
    let ids = ["fixture", "fixture-two"];
    for (root, cid) in roots.iter().zip(ids) {
        prime_network_sysctls();
        client
            .create_container(ctx(), &request(root, cid, 65536, 65536))
            .await
            .unwrap_or_else(|e| panic!("CreateContainer {}: {:?}", cid, e));
        client
            .start_container(
                ctx(),
                &StartContainerRequest {
                    container_id: cid.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("StartContainer {}: {:?}", cid, e));
        wait_ready(root).await;
        assert_map(root, "uid_map");
        assert_map(root, "gid_map");
        println!(
            "--- {cid}: in-container evidence ---\n{}",
            read(root, "log")
        );
    }
    for ns in ["user", "ipc", "uts"] {
        assert_eq!(
            read(&roots[0], ns),
            read(&roots[1], ns),
            "{ns} must be shared"
        );
    }
    for ns in ["pid", "mnt"] {
        assert_ne!(
            read(&roots[0], ns),
            read(&roots[1], ns),
            "{ns} must be private"
        );
    }
    assert_ne!(
        read(&roots[0], "user").trim(),
        host_user_ns.to_str().expect("namespace identity"),
        "the sandbox must not use the agent's user namespace"
    );
    assert_eq!(
        fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap(),
        host_core_pattern,
        "the host-global core_pattern changed"
    );
    // The independently changed UID and GID mappings must each be rejected.
    mismatch(&client, &roots[0], "fixture-bad-uid", 65537, 65536).await;
    mismatch(&client, &roots[0], "fixture-bad-gid", 65536, 65537).await;

    for (root, cid) in roots.iter().zip(ids) {
        fs::write(root.join("evidence/release"), "release").unwrap();
        let response = client
            .wait_process(
                ctx(),
                &WaitProcessRequest {
                    container_id: cid.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("WaitProcess {}: {:?}", cid, e));
        assert_eq!(response.status, 0, "container {cid} exited unsuccessfully");
        client
            .remove_container(
                ctx(),
                &RemoveContainerRequest {
                    container_id: cid.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("RemoveContainer {}: {:?}", cid, e));
    }
    client
        .destroy_sandbox(ctx(), &DestroySandboxRequest::default())
        .await
        .expect("DestroySandbox");
}

#[tokio::test]
#[ignore = "requires the privileged, isolated Docker environment in userns-fixture-run.sh"]
async fn sandbox_userns_exists_before_cgroup_attach() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;

    let base = PathBuf::from(std::env::var_os("USERNS_FIXTURE_ROOT").expect("USERNS_FIXTURE_ROOT"));
    let (_agent, client) = start_agent(&base).await;
    let root = base.join("one");
    let result = client
        .create_container(ctx(), &request(&root, "fixture", 65536, 65536))
        .await;
    if let Err(err) = &result {
        assert!(
            format!("{:?}", err).to_lowercase().contains("cgroup"),
            "unexpected creation failure: {:?}",
            err
        );
    }

    let nsdir = Path::new("/var/run/sandbox-ns");
    let user = fs::metadata(nsdir.join("user")).expect("sandbox user namespace must persist");
    let ipc = fs::metadata(nsdir.join("user-ipc")).expect("sandbox IPC namespace must persist");
    let uts = fs::metadata(nsdir.join("user-uts")).expect("sandbox UTS namespace must persist");
    let sysfs_path = fs::canonicalize(nsdir.join("user-sysfs")).unwrap();
    let mount_id = || {
        let table = fs::read_to_string("/proc/self/mountinfo").unwrap();
        let line = table
            .lines()
            .find(|line| line.split_whitespace().nth(4) == sysfs_path.to_str())
            .expect("sandbox sysfs mount");
        let fields: Vec<_> = line.split_whitespace().collect();
        for flag in ["ro", "nosuid", "nodev", "noexec"] {
            assert!(
                fields[5].split(',').any(|part| part == flag),
                "missing {}: {}",
                flag,
                line
            );
        }
        fields[0].to_owned()
    };
    let original_sysfs = mount_id();
    assert_ne!(
        user.ino(),
        fs::metadata("/proc/self/ns/user").unwrap().ino()
    );
    assert_ne!(ipc.ino(), fs::metadata(nsdir.join("ipc")).unwrap().ino());
    assert_ne!(uts.ino(), fs::metadata(nsdir.join("uts")).unwrap().ino());
    for name in ["user-ipc", "user-uts"] {
        let namespace = fs::File::open(nsdir.join(name)).unwrap();
        // NS_GET_USERNS returns a descriptor for the namespace's owner.
        let fd = unsafe { libc::ioctl(namespace.as_raw_fd(), 0xb701) };
        assert!(
            fd >= 0,
            "NS_GET_USERNS failed: {}",
            std::io::Error::last_os_error()
        );
        let owner = unsafe { fs::File::from_raw_fd(fd) };
        assert_eq!(
            owner.metadata().unwrap().ino(),
            user.ino(),
            "{} owner",
            name
        );
    }
    let output = Command::new("nsenter")
        .arg(format!("--user={}", nsdir.join("user").display()))
        .arg(format!("--ipc={}", nsdir.join("user-ipc").display()))
        .arg(format!("--uts={}", nsdir.join("user-uts").display()))
        .args(["--", "/bin/cat", "/proc/sys/kernel/hostname"])
        .output()
        .expect("enter sandbox namespaces");
    assert!(
        output.status.success(),
        "nsenter: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "fixture-sandbox"
    );
    let repeat = client
        .create_container(ctx(), &request(&root, "fixture-repeat", 65536, 65536))
        .await;
    if let Err(err) = &repeat {
        assert!(
            format!("{:?}", err).to_lowercase().contains("cgroup"),
            "unexpected repeated creation failure: {:?}",
            err
        );
    }
    assert_eq!(user.ino(), fs::metadata(nsdir.join("user")).unwrap().ino());
    assert_eq!(
        ipc.ino(),
        fs::metadata(nsdir.join("user-ipc")).unwrap().ino()
    );
    assert_eq!(
        uts.ino(),
        fs::metadata(nsdir.join("user-uts")).unwrap().ino()
    );
    assert_eq!(
        original_sysfs,
        mount_id(),
        "the sandbox must reuse its sysfs mount"
    );
    if repeat.is_ok() {
        client
            .remove_container(
                ctx(),
                &RemoveContainerRequest {
                    container_id: "fixture-repeat".into(),
                    ..Default::default()
                },
            )
            .await
            .expect("RemoveContainer repeat");
    }
    mismatch(&client, &root, "fixture-bad-uid", 65537, 65536).await;
    mismatch(&client, &root, "fixture-bad-gid", 65536, 65537).await;
    assert_eq!(user.ino(), fs::metadata(nsdir.join("user")).unwrap().ino());
    if result.is_ok() {
        client
            .remove_container(
                ctx(),
                &RemoveContainerRequest {
                    container_id: "fixture".into(),
                    ..Default::default()
                },
            )
            .await
            .expect("RemoveContainer");
    }
    client
        .destroy_sandbox(ctx(), &DestroySandboxRequest::default())
        .await
        .expect("DestroySandbox");
}
