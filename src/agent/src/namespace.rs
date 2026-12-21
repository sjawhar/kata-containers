// Copyright (c) 2019 Ant Financial
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::{anyhow, Context, Result};
use nix::mount::{self, MntFlags, MsFlags};
use nix::sched::{unshare, CloneFlags};
use nix::unistd::{getpid, gettid, setresgid, setresuid, Gid, Uid};
use oci_spec::runtime::LinuxIdMapping;
use slog::Logger;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tracing::instrument;

use crate::mount::baremount;

const PERSISTENT_NS_DIR: &str = "/var/run/sandbox-ns";
pub const NSTYPEIPC: &str = "ipc";
pub const NSTYPEUTS: &str = "uts";
pub const NSTYPEPID: &str = "pid";

#[instrument]
pub fn get_current_thread_ns_path(ns_type: &str) -> String {
    format!("/proc/{}/task/{}/ns/{}", getpid(), gettid(), ns_type)
}

#[derive(Debug)]
pub struct Namespace {
    logger: Logger,
    pub path: String,
    persistent_ns_dir: String,
    ns_type: NamespaceType,
    //only used for uts namespace
    pub hostname: Option<String>,
}

impl Namespace {
    #[instrument]
    pub fn new(logger: &Logger) -> Self {
        Namespace {
            logger: logger.clone(),
            path: String::from(""),
            persistent_ns_dir: String::from(PERSISTENT_NS_DIR),
            ns_type: NamespaceType::Ipc,
            hostname: None,
        }
    }

    #[instrument]
    pub fn get_ipc(mut self) -> Self {
        self.ns_type = NamespaceType::Ipc;
        self
    }

    #[instrument]
    pub fn get_uts(mut self, hostname: &str) -> Self {
        self.ns_type = NamespaceType::Uts;
        if !hostname.is_empty() {
            self.hostname = Some(String::from(hostname));
        }
        self
    }

    #[instrument]
    pub fn get_pid(mut self) -> Self {
        self.ns_type = NamespaceType::Pid;
        self
    }

    #[allow(dead_code)]
    pub fn set_root_dir(mut self, dir: &str) -> Self {
        self.persistent_ns_dir = dir.to_string();
        self
    }

    // setup creates persistent namespace without switching to it.
    // Note, pid namespaces cannot be persisted.
    #[instrument]
    #[allow(clippy::question_mark)]
    pub async fn setup(mut self) -> Result<Self> {
        fs::create_dir_all(&self.persistent_ns_dir)?;

        let ns_path = PathBuf::from(&self.persistent_ns_dir);
        let ns_type = self.ns_type;
        if ns_type == NamespaceType::Pid {
            return Err(anyhow!("Cannot persist namespace of PID type"));
        }
        let logger = self.logger.clone();

        let new_ns_path = ns_path.join(ns_type.get());

        File::create(new_ns_path.as_path())?;

        self.path = new_ns_path.clone().into_os_string().into_string().unwrap();
        let hostname = self.hostname.clone();

        let new_thread = std::thread::spawn(move || {
            if let Err(err) = || -> Result<()> {
                let origin_ns_path = get_current_thread_ns_path(ns_type.get());

                let source = Path::new(&origin_ns_path);
                let destination = new_ns_path.as_path();

                File::open(source)?;

                // Create a new netns on the current thread.
                let cf = ns_type.get_flags();

                unshare(cf)?;

                if ns_type == NamespaceType::Uts {
                    if let Some(host) = hostname {
                        nix::unistd::sethostname(host)?;
                    }
                }
                // Bind mount the new namespace from the current thread onto the mount point to persist it.

                let mut flags = MsFlags::empty();
                flags |= MsFlags::MS_BIND | MsFlags::MS_REC;

                baremount(source, destination, "none", flags, "", &logger).map_err(|e| {
                    anyhow!(
                        "Failed to mount {:?} to {:?} with err:{:?}",
                        source,
                        destination,
                        e
                    )
                })?;

                Ok(())
            }() {
                return Err(err);
            }

            Ok(())
        });

        new_thread
            .join()
            .map_err(|e| anyhow!("Failed to join thread {:?}!", e))??;

        Ok(self)
    }
}

type IdMap = Vec<(u32, u32, u32)>;

fn normalize_mappings(mappings: &[LinuxIdMapping]) -> IdMap {
    let mut result: IdMap = mappings
        .iter()
        .filter(|mapping| mapping.size() != 0)
        .map(|mapping| (mapping.container_id(), mapping.host_id(), mapping.size()))
        .collect();
    result.sort_unstable();
    result
}

fn write_mappings(pid: u32, kind: &str, mappings: &IdMap) -> Result<()> {
    let data: String = mappings
        .iter()
        .map(|(container, host, size)| format!("{container} {host} {size}\n"))
        .collect();
    fs::write(format!("/proc/{pid}/{kind}_map"), data)
        .with_context(|| format!("write sandbox {kind} mapping"))
}

fn expect_helper_message(reader: &mut impl BufRead, expected: &str) -> Result<()> {
    let mut message = String::new();
    reader.read_line(&mut message)?;
    if message.trim_end() != expected {
        return Err(anyhow!(
            "sandbox user namespace helper failed at {expected}: {message:?}"
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct SharedUserNamespace {
    pub user_path: String,
    pub ipc_path: String,
    pub uts_path: String,
    pub sysfs_path: String,
    uid_mappings: IdMap,
    gid_mappings: IdMap,
}

impl SharedUserNamespace {
    pub fn setup(hostname: &str, uids: &[LinuxIdMapping], gids: &[LinuxIdMapping]) -> Result<Self> {
        let uid_mappings = normalize_mappings(uids);
        let gid_mappings = normalize_mappings(gids);
        if !uid_mappings.iter().any(|m| m.0 == 0) || !gid_mappings.iter().any(|m| m.0 == 0) {
            return Err(anyhow!(
                "sandbox user namespace mappings must include UID and GID 0"
            ));
        }

        // Re-exec before unshare: the agent's Tokio runtime is multithreaded.
        let mut child = Command::new(std::env::current_exe()?)
            .arg("shared-userns")
            .env("KATA_SHARED_USERNS_HOSTNAME", hostname)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("start sandbox user namespace helper")?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing helper stdin"))?;
        let mut stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("missing helper stdout"))?,
        );
        let mut created = Vec::<PathBuf>::new();
        let mut mounted = Vec::<PathBuf>::new();
        let mut sysfs_dir = None;
        let result = (|| -> Result<Self> {
            expect_helper_message(&mut stdout, "userns")?;
            write_mappings(child.id(), "uid", &uid_mappings)?;
            write_mappings(child.id(), "gid", &gid_mappings)?;
            stdin.write_all(b"mapped\n")?;
            stdin.flush()?;
            expect_helper_message(&mut stdout, "namespaces")?;

            fs::create_dir_all(PERSISTENT_NS_DIR)?;
            for (name, kind) in [("user", "user"), ("user-ipc", "ipc"), ("user-uts", "uts")] {
                let target = Path::new(PERSISTENT_NS_DIR).join(name);
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?;
                created.push(target.clone());
                let source = PathBuf::from(format!("/proc/{}/ns/{kind}", child.id()));
                mount::mount(
                    Some(source.as_path()),
                    target.as_path(),
                    None::<&str>,
                    MsFlags::MS_BIND,
                    None::<&str>,
                )
                .with_context(|| format!("persist sandbox {kind} namespace"))?;
                mounted.push(target);
            }
            let sysfs = Path::new(PERSISTENT_NS_DIR).join("user-sysfs");
            fs::create_dir(&sysfs)?;
            sysfs_dir = Some(sysfs.clone());
            mount::mount(
                Some("/sys"),
                sysfs.as_path(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .context("bind sandbox sysfs")?;
            mounted.push(sysfs.clone());
            mount::mount(
                None::<&str>,
                sysfs.as_path(),
                None::<&str>,
                MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV
                    | MsFlags::MS_NOEXEC,
                None::<&str>,
            )
            .context("make sandbox sysfs read-only")?;
            stdin.write_all(b"mounted\n")?;
            stdin.flush()?;
            Ok(Self {
                user_path: format!("{PERSISTENT_NS_DIR}/user"),
                ipc_path: format!("{PERSISTENT_NS_DIR}/user-ipc"),
                uts_path: format!("{PERSISTENT_NS_DIR}/user-uts"),
                sysfs_path: format!("{PERSISTENT_NS_DIR}/user-sysfs"),
                uid_mappings,
                gid_mappings,
            })
        })();
        if result.is_err() {
            for path in mounted.iter().rev() {
                let _ = mount::umount2(path, MntFlags::MNT_DETACH);
            }
            for path in created.iter().rev() {
                let _ = fs::remove_file(path);
            }
            if let Some(path) = sysfs_dir {
                let _ = fs::remove_dir(path);
            }
        }
        result
    }

    pub fn check_mappings(&self, uids: &[LinuxIdMapping], gids: &[LinuxIdMapping]) -> Result<()> {
        if self.uid_mappings != normalize_mappings(uids)
            || self.gid_mappings != normalize_mappings(gids)
        {
            return Err(anyhow!("sandbox user namespace mapping mismatch"));
        }
        Ok(())
    }

    pub fn cleanup(&self) -> Result<()> {
        mount::umount2(self.sysfs_path.as_str(), MntFlags::MNT_DETACH)?;
        fs::remove_dir(&self.sysfs_path)?;
        for path in [&self.uts_path, &self.ipc_path, &self.user_path] {
            mount::umount2(path.as_str(), MntFlags::MNT_DETACH)?;
            fs::remove_file(path)?;
        }
        Ok(())
    }
}

pub fn shared_userns_helper() -> Result<()> {
    unshare(CloneFlags::CLONE_NEWUSER).context("create sandbox user namespace")?;
    let mut stdout = std::io::stdout().lock();
    let mut stdin = std::io::stdin().lock();
    writeln!(stdout, "userns")?;
    stdout.flush()?;
    expect_helper_message(&mut stdin, "mapped")?;
    setresgid(Gid::from_raw(0), Gid::from_raw(0), Gid::from_raw(0))?;
    setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0))?;
    unshare(CloneFlags::CLONE_NEWIPC | CloneFlags::CLONE_NEWUTS)?;
    let hostname = std::env::var("KATA_SHARED_USERNS_HOSTNAME")?;
    if !hostname.is_empty() {
        nix::unistd::sethostname(hostname)?;
    }
    writeln!(stdout, "namespaces")?;
    stdout.flush()?;
    expect_helper_message(&mut stdin, "mounted")?;
    Ok(())
}

/// Represents the Namespace type.
#[derive(Clone, Copy, PartialEq)]
enum NamespaceType {
    Ipc,
    Uts,
    Pid,
}

impl NamespaceType {
    /// Get the string representation of the namespace type.
    pub fn get(&self) -> &str {
        match *self {
            Self::Ipc => "ipc",
            Self::Uts => "uts",
            Self::Pid => "pid",
        }
    }

    /// Get the associate flags with the namespace type.
    pub fn get_flags(&self) -> CloneFlags {
        match *self {
            Self::Ipc => CloneFlags::CLONE_NEWIPC,
            Self::Uts => CloneFlags::CLONE_NEWUTS,
            Self::Pid => CloneFlags::CLONE_NEWPID,
        }
    }
}

impl fmt::Debug for NamespaceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.get())
    }
}

#[cfg(test)]
mod tests {
    use super::{Namespace, NamespaceType};
    use crate::mount::remove_mounts;
    use nix::sched::CloneFlags;
    use rstest::rstest;
    use tempfile::Builder;
    use test_utils::skip_if_not_root;

    #[tokio::test]
    async fn test_setup_persistent_ns() {
        skip_if_not_root!();
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());
        let tmpdir = Builder::new().prefix("ipc").tempdir().unwrap();

        let ns_ipc = Namespace::new(&logger)
            .get_ipc()
            .set_root_dir(tmpdir.path().to_str().unwrap())
            .setup()
            .await;

        assert!(ns_ipc.is_ok());
        assert!(remove_mounts(&[ns_ipc.unwrap().path]).is_ok());

        let logger = slog::Logger::root(slog::Discard, o!());
        let tmpdir = Builder::new().prefix("uts").tempdir().unwrap();

        let ns_uts = Namespace::new(&logger)
            .get_uts("test_hostname")
            .set_root_dir(tmpdir.path().to_str().unwrap())
            .setup()
            .await;

        assert!(ns_uts.is_ok());
        assert!(remove_mounts(&[ns_uts.unwrap().path]).is_ok());

        // Check it cannot persist pid namespaces.
        let logger = slog::Logger::root(slog::Discard, o!());
        let tmpdir = Builder::new().prefix("pid").tempdir().unwrap();

        let ns_pid = Namespace::new(&logger)
            .get_pid()
            .set_root_dir(tmpdir.path().to_str().unwrap())
            .setup()
            .await;

        assert!(ns_pid.is_err());
    }

    #[rstest]
    #[case::ipc(NamespaceType::Ipc, "ipc", CloneFlags::CLONE_NEWIPC)]
    #[case::uts(NamespaceType::Uts, "uts", CloneFlags::CLONE_NEWUTS)]
    #[case::pid(NamespaceType::Pid, "pid", CloneFlags::CLONE_NEWPID)]
    fn test_namespace_type(
        #[case] ns_type: NamespaceType,
        #[case] ns_name: &str,
        #[case] ns_flag: CloneFlags,
    ) {
        assert_eq!(ns_name, ns_type.get());
        assert_eq!(ns_flag, ns_type.get_flags());
    }

    #[test]
    fn test_new() {
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());
        let ns_ipc = Namespace::new(&logger);
        assert_eq!(NamespaceType::Ipc, ns_ipc.ns_type);
    }

    #[test]
    fn test_get_ipc() {
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());

        let ns_ipc = Namespace::new(&logger).get_ipc();
        assert_eq!(NamespaceType::Ipc, ns_ipc.ns_type);
    }

    #[test]
    fn test_get_uts_with_hostname() {
        let hostname = String::from("a.test.com");
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());

        let ns_uts = Namespace::new(&logger).get_uts(hostname.as_str());
        assert_eq!(NamespaceType::Uts, ns_uts.ns_type);
        assert!(ns_uts.hostname.is_some());
    }

    #[test]
    fn test_get_uts() {
        let hostname = String::from("");
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());

        let ns_uts = Namespace::new(&logger).get_uts(hostname.as_str());
        assert_eq!(NamespaceType::Uts, ns_uts.ns_type);
        assert!(ns_uts.hostname.is_none());
    }

    #[test]
    fn test_get_pid() {
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());

        let ns_pid = Namespace::new(&logger).get_pid();
        assert_eq!(NamespaceType::Pid, ns_pid.ns_type);
    }

    #[test]
    fn test_set_root_dir() {
        // Create dummy logger and temp folder.
        let logger = slog::Logger::root(slog::Discard, o!());
        let tmpdir = Builder::new().prefix("pid").tempdir().unwrap();

        let ns_root = Namespace::new(&logger).set_root_dir(tmpdir.path().to_str().unwrap());
        assert_eq!(NamespaceType::Ipc, ns_root.ns_type);
        assert_eq!(ns_root.persistent_ns_dir, tmpdir.path().to_str().unwrap());
    }

    #[rstest]
    #[case::namespace_type_get_ipc(NamespaceType::Ipc, "ipc")]
    #[case::namespace_type_get_uts(NamespaceType::Uts, "uts")]
    #[case::namespace_type_get_pid(NamespaceType::Pid, "pid")]
    fn test_namespace_type_get(#[case] ns_type: NamespaceType, #[case] ns_name: &str) {
        assert_eq!(ns_name, ns_type.get())
    }

    #[rstest]
    #[case::namespace_type_get_flags_ipc(NamespaceType::Ipc, CloneFlags::CLONE_NEWIPC)]
    #[case::namespace_type_get_flags_uts(NamespaceType::Uts, CloneFlags::CLONE_NEWUTS)]
    #[case::namespace_type_get_flags_pid(NamespaceType::Pid, CloneFlags::CLONE_NEWPID)]
    fn test_namespace_type_get_flags(#[case] ns_type: NamespaceType, #[case] ns_flag: CloneFlags) {
        // Run the tests
        assert_eq!(ns_flag, ns_type.get_flags())
    }
}
