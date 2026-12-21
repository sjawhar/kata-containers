// Copyright (c) 2026 The Kata Containers community
// SPDX-License-Identifier: Apache-2.0
//
// Exercise rustjail's real re-exec path in a disposable privileged container.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use oci_spec::runtime::Spec;
use rustjail::container::{BaseContainer, LinuxContainer};
use rustjail::process::Process;
use rustjail::specconv::CreateOpts;
use serde_json::json;
use slog::{o, Drain, Logger};

struct Log;
impl Drain for Log {
    type Ok = ();
    type Err = std::io::Error;
    fn log(&self, record: &slog::Record<'_>, _: &slog::OwnedKVList) -> std::io::Result<()> {
        eprintln!("{}", record.msg());
        Ok(())
    }
}

fn spec(root: &Path, ipc: &str, uts: &str, user: Option<&str>) -> Result<Spec> {
    let mut user_ns = json!({"type":"user"});
    if let Some(path) = user {
        user_ns["path"] = json!(path);
    }
    let uid: u32 = env::var("USERNS_FIXTURE_UID")
        .unwrap_or_else(|_| "0".into())
        .parse()?;
    let extra_group = env::var("USERNS_FIXTURE_GROUP").unwrap_or_default();
    let mut process_user = json!({"uid": uid, "gid": uid});
    if !extra_group.is_empty() {
        process_user["additionalGids"] = json!([extra_group.parse::<u32>()?]);
    }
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
    let mut spec: Spec = serde_json::from_value(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": process_user,
            "args": ["/bin/sh", "/probe.sh"],
            "env": ["PATH=/bin:/usr/bin", "HOME=/", format!("USERNS_EXPECT_GROUP={extra_group}")],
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
            "uidMappings": [{"containerID":0, "hostID":65536, "size":4294836224u64}],
            "gidMappings": [{"containerID":0, "hostID":65536, "size":4294836224u64}],
            "namespaces": [
                {"type":"pid"}, {"type":"ipc", "path":ipc}, {"type":"uts", "path":uts},
                {"type":"mount"}, user_ns
            ],
            "devices": [
                {"path":"/dev/net/tun", "type":"c", "major":10, "minor":200, "fileMode":438, "uid":0, "gid":0},
                {"path":"/dev/fuse", "type":"c", "major":10, "minor":229, "fileMode":438, "uid":0, "gid":0}
            ],
            "sysctl": {"net.ipv4.ip_unprivileged_port_start":"0", "net.ipv4.ping_group_range":"0 2147483647"}
        }
    }))?;
    // Docker on this host does not permit moving the child into a cgroup.
    // Leave cgroup resources unset so this exercises namespace setup itself.
    spec.linux_mut().as_mut().unwrap().set_resources(None);
    if env::var("USERNS_FIXTURE_MODE").ok().as_deref() == Some("host") {
        let linux = spec.linux_mut().as_mut().unwrap();
        linux.set_uid_mappings(None);
        linux.set_gid_mappings(None);
        linux
            .namespaces_mut()
            .as_mut()
            .unwrap()
            .retain(|ns| ns.typ() != oci_spec::runtime::LinuxNamespaceType::User);
        spec.process_mut()
            .as_mut()
            .unwrap()
            .set_args(Some(vec!["/bin/sh".into(), "/host-probe.sh".into()]));
    }
    Ok(spec)
}

async fn wait_ready(root: &Path) -> Result<()> {
    let evidence = root.join("evidence");
    let start = Instant::now();
    loop {
        if evidence.join("ready").exists() {
            return Ok(());
        }
        if evidence.join("failed").exists() || start.elapsed() > Duration::from_secs(45) {
            return Err(anyhow!(
                "container probe failed: {}",
                fs::read_to_string(evidence.join("log")).unwrap_or_default()
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn run() -> Result<()> {
    capctl::prctl::set_subreaper(true).map_err(|e| anyhow!(e))?;
    let logger = Logger::root(Log.fuse(), o!());
    let _guard = slog_scope::set_global_logger(logger.clone());
    let root = PathBuf::from(env::var("USERNS_FIXTURE_ROOT")?);
    let ipc = env::var("USERNS_FIXTURE_IPC")?;
    let uts = env::var("USERNS_FIXTURE_UTS")?;
    let user = env::var("USERNS_FIXTURE_USER").ok();
    let limit = libc::rlimit {
        rlim_cur: 65536,
        rlim_max: 65536,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut containers = Vec::new();
    for (name, id) in [("one", "fixture-one"), ("two", "fixture-two")] {
        fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "1024")?;
        fs::write("/proc/sys/net/ipv4/ping_group_range", "1 1")?;
        let container_root = root.join(name);
        let spec = spec(&container_root, &ipc, &uts, user.as_deref())?;
        let process = spec.process().as_ref().unwrap().clone();
        let opts = CreateOpts {
            spec: Some(spec),
            ..Default::default()
        };
        let base = root.join("containers");
        let mut ctr = LinuxContainer::new(
            id.to_string(),
            base.display().to_string(),
            None,
            opts,
            &logger,
        )?;
        let process = Process::new(&logger, &process, id, true, 0, None)?;
        ctr.run(process)
            .await
            .context("create and start container")?;
        let port = fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")?;
        let groups = fs::read_to_string("/proc/sys/net/ipv4/ping_group_range")?;
        if port.trim() != "0"
            || groups.split_whitespace().collect::<Vec<_>>() != ["0", "2147483647"]
        {
            return Err(anyhow!(
                "guest network sysctls not applied: port={:?}, groups={:?}",
                port,
                groups
            ));
        }
        wait_ready(&container_root).await?;
        if env::var("USERNS_FIXTURE_MODE").ok().as_deref() != Some("host") {
            for name in ["uid_map", "gid_map"] {
                let map = fs::read_to_string(container_root.join("evidence").join(name))?;
                if map.split_whitespace().collect::<Vec<_>>() != ["0", "65536", "4294836224"] {
                    return Err(anyhow!("unexpected {}: {}", name, map));
                }
            }
        }
        println!(
            "--- {} ---\n{}",
            id,
            fs::read_to_string(container_root.join("evidence/log"))?
        );
        containers.push((container_root, ctr));
    }
    for ns in ["user", "ipc", "uts"] {
        let a = fs::read(containers[0].0.join("evidence").join(ns))?;
        let b = fs::read(containers[1].0.join("evidence").join(ns))?;
        if a != b {
            return Err(anyhow!("{} not shared", ns));
        }
    }
    for ns in ["pid", "mnt"] {
        let a = fs::read(containers[0].0.join("evidence").join(ns))?;
        let b = fs::read(containers[1].0.join("evidence").join(ns))?;
        if a == b {
            return Err(anyhow!("{} unexpectedly shared", ns));
        }
    }
    for (root, mut ctr) in containers {
        fs::write(root.join("evidence/release"), "release")?;
        let status =
            nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(ctr.init_process_pid), None)?;
        if status
            != nix::sys::wait::WaitStatus::Exited(
                nix::unistd::Pid::from_raw(ctr.init_process_pid),
                0,
            )
        {
            return Err(anyhow!("container exit: {:?}", status));
        }
        ctr.destroy().await?;
    }
    Ok(())
}

fn main() -> Result<()> {
    if env::args().nth(1).as_deref() == Some("init") {
        rustjail::container::init_child();
        return Ok(());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run())
}
