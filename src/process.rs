use crate::policy::ProcessSubject;
use anyhow::Context;
use anyhow::{Result, anyhow};
use std::collections::HashMap;
#[cfg(not(coverage))]
use std::fs;
#[cfg(not(coverage))]
use std::path::Path;
use std::path::PathBuf;

/// Session keys forwarded to authd so it can reach the target Wayland/logind session.
pub const WAYLAND_ENV_KEYS: &[&str] = &[
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_ID",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Pi tool-call context exported by pi to tool child processes. These values are
/// attacker-controllable and display-only: they label the approval dialog and must
/// never influence a policy decision, grant, cache key, or rule match.
pub const PI_SESSION_ID_ENV: &str = "PI_SESSION_ID";
pub const PI_TOOL_ENV: &str = "PI_TOOL";

#[cfg(any(test, not(coverage)))]
const PI_CONTEXT_ENV_KEYS: &[&str] = &[PI_SESSION_ID_ENV, PI_TOOL_ENV];

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProcessAncestor {
    pub pid: i32,
    pub executable: PathBuf,
    pub start_time_ticks: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub pid: i32,
    pub executable: Option<PathBuf>,
    pub command: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub start_time_ticks: Option<u64>,
    pub ancestors: Vec<PathBuf>,
    pub ancestor_processes: Vec<ProcessAncestor>,
}

impl ProcessIdentity {
    pub fn from_executable(pid: i32, executable: PathBuf) -> Self {
        Self {
            pid,
            command: vec![executable.display().to_string()],
            executable: Some(executable),
            cwd: None,
            start_time_ticks: None,
            ancestors: Vec::new(),
            ancestor_processes: Vec::new(),
        }
    }

    pub fn unknown(pid: i32) -> Self {
        Self {
            pid,
            executable: None,
            command: Vec::new(),
            cwd: None,
            start_time_ticks: None,
            ancestors: Vec::new(),
            ancestor_processes: Vec::new(),
        }
    }

    pub fn subject(&self) -> ProcessSubject {
        let executable = self
            .executable
            .clone()
            .or_else(|| self.command.first().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("unknown"));

        ProcessSubject {
            executable,
            command: self.command.clone(),
            ancestors: self.ancestors.clone(),
        }
    }
}

pub fn inspect_process(pid: i32) -> Result<ProcessIdentity> {
    inspect_process_from_procfs(pid)
}

#[cfg(not(coverage))]
pub fn is_process_generation_current(pid: i32, expected_start_time_ticks: u64) -> bool {
    let stat_path = PathBuf::from("/proc").join(pid.to_string()).join("stat");
    read_start_time_ticks(stat_path)
        .ok()
        .flatten()
        .is_some_and(|start_time_ticks| start_time_ticks == expected_start_time_ticks)
}

#[cfg(coverage)]
pub fn is_process_generation_current(_pid: i32, _expected_start_time_ticks: u64) -> bool {
    true
}

#[cfg(not(coverage))]
fn inspect_process_from_procfs(pid: i32) -> Result<ProcessIdentity> {
    let proc_dir = PathBuf::from("/proc").join(pid.to_string());
    let executable = read_exe_link(&proc_dir.join("exe"));
    let cwd = fs::read_link(proc_dir.join("cwd")).ok();
    let command = read_command(&proc_dir)?;
    let start_time_ticks = read_start_time_ticks(proc_dir.join("stat"))?;
    let ancestor_processes = read_ancestor_processes(pid);
    let ancestors = ancestor_processes
        .iter()
        .map(|ancestor| ancestor.executable.clone())
        .collect();

    Ok(ProcessIdentity {
        pid,
        executable,
        command,
        cwd,
        start_time_ticks,
        ancestors,
        ancestor_processes,
    })
}

#[cfg(coverage)]
fn inspect_process_from_procfs(pid: i32) -> Result<ProcessIdentity> {
    Err(anyhow!(
        "procfs inspection disabled in coverage build for pid {pid}"
    ))
}

/// Read a `/proc/<pid>/exe` link, trimming the kernel's `" (deleted)"` marker.
/// The kernel appends that suffix verbatim when the backing binary was replaced
/// (e.g. an in-place package upgrade) while the process keeps running; the
/// recorded path is otherwise the original launch path. Without trimming, a
/// long-running process whose binary was upgraded would present a subject like
/// `".../firefox (deleted)"` and fail to match its own owner rule.
#[cfg(not(coverage))]
fn read_exe_link(link: &Path) -> Option<PathBuf> {
    fs::read_link(link).ok().map(strip_deleted_suffix)
}

#[cfg(any(test, not(coverage)))]
fn strip_deleted_suffix(path: PathBuf) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;

    const DELETED_SUFFIX: &[u8] = b" (deleted)";
    match path.as_os_str().as_bytes().strip_suffix(DELETED_SUFFIX) {
        Some(trimmed) => PathBuf::from(std::ffi::OsStr::from_bytes(trimmed)),
        None => path,
    }
}

pub fn read_prompt_env(pid: i32) -> HashMap<String, String> {
    read_prompt_env_from_procfs(pid)
}

#[cfg(not(coverage))]
fn read_prompt_env_from_procfs(pid: i32) -> HashMap<String, String> {
    let path = PathBuf::from("/proc").join(pid.to_string()).join("environ");
    let Ok(bytes) = fs::read(path) else {
        return HashMap::new();
    };

    select_prompt_env(&bytes)
}

#[cfg(coverage)]
fn read_prompt_env_from_procfs(_pid: i32) -> HashMap<String, String> {
    HashMap::new()
}

#[cfg(any(test, not(coverage)))]
fn select_prompt_env(bytes: &[u8]) -> HashMap<String, String> {
    parse_environ(bytes)
        .into_iter()
        .filter(|(key, _)| {
            WAYLAND_ENV_KEYS.contains(&key.as_str()) || PI_CONTEXT_ENV_KEYS.contains(&key.as_str())
        })
        .collect()
}

pub fn parse_environ(bytes: &[u8]) -> HashMap<String, String> {
    bytes
        .split(|byte| *byte == 0)
        .filter_map(parse_env_entry)
        .collect()
}

fn parse_env_entry(entry: &[u8]) -> Option<(String, String)> {
    let separator = entry.iter().position(|byte| *byte == b'=')?;
    let key = String::from_utf8(entry[..separator].to_vec()).ok()?;
    let value = String::from_utf8(entry[separator + 1..].to_vec()).ok()?;

    Some((key, value))
}

pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .filter_map(|arg| String::from_utf8(arg.to_vec()).ok())
        .collect()
}

pub fn parse_start_time_ticks(stat: &str) -> Result<u64> {
    let fields_after_command = parse_stat_fields_after_command(stat)?;
    let start_time_index = 19;

    fields_after_command
        .get(start_time_index)
        .ok_or_else(|| anyhow!("proc stat is missing start time field"))?
        .parse()
        .context("proc stat start time is not an integer")
}

pub fn parse_parent_pid(stat: &str) -> Result<i32> {
    let fields_after_command = parse_stat_fields_after_command(stat)?;
    let parent_pid_index = 1;

    fields_after_command
        .get(parent_pid_index)
        .ok_or_else(|| anyhow!("proc stat is missing parent pid field"))?
        .parse()
        .context("proc stat parent pid is not an integer")
}

fn parse_stat_fields_after_command(stat: &str) -> Result<Vec<&str>> {
    let command_end = stat
        .rfind(") ")
        .ok_or_else(|| anyhow!("proc stat is missing closing command name"))?;

    Ok(stat[command_end + 2..].split_whitespace().collect())
}

#[cfg(not(coverage))]
fn read_cmdline(path: PathBuf) -> Result<Vec<String>> {
    let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;

    Ok(parse_cmdline(&bytes))
}

#[cfg(not(coverage))]
fn read_command(proc_dir: &Path) -> Result<Vec<String>> {
    let command = read_cmdline(proc_dir.join("cmdline"))?;
    if !command.is_empty() {
        return Ok(command);
    }

    let comm = fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
    Ok(parse_comm(&comm).into_iter().collect())
}

pub fn parse_comm(comm: &str) -> Option<String> {
    let name = comm.trim();
    if name.is_empty() {
        return None;
    }

    Some(name.to_string())
}

#[cfg(not(coverage))]
fn read_start_time_ticks(path: PathBuf) -> Result<Option<u64>> {
    let stat = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;

    Ok(Some(parse_start_time_ticks(&stat)?))
}

#[cfg(not(coverage))]
fn read_ancestor_processes(pid: i32) -> Vec<ProcessAncestor> {
    let mut ancestors = Vec::new();
    let mut current_pid = pid;
    let mut current_stat = {
        let proc_dir = PathBuf::from("/proc").join(current_pid.to_string());
        let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) else {
            return ancestors;
        };
        stat
    };

    for _ in 0..32 {
        let Ok(parent_pid) = parse_parent_pid(&current_stat) else {
            break;
        };
        if parent_pid <= 1 || parent_pid == current_pid {
            break;
        }

        let parent_proc_dir = PathBuf::from("/proc").join(parent_pid.to_string());
        let parent_stat = fs::read_to_string(parent_proc_dir.join("stat")).ok();
        if let Some(executable) = read_exe_link(&parent_proc_dir.join("exe")) {
            let start_time_ticks = parent_stat
                .as_deref()
                .and_then(|stat| parse_start_time_ticks(stat).ok());
            ancestors.push(ProcessAncestor {
                pid: parent_pid,
                executable,
                start_time_ticks,
            });
        }

        current_pid = parent_pid;
        let Some(stat) = parent_stat else {
            break;
        };
        current_stat = stat;
    }

    ancestors
}

#[cfg(test)]
mod tests {
    use super::{ProcessIdentity, parse_environ, select_prompt_env, strip_deleted_suffix};
    #[cfg(coverage)]
    use super::{inspect_process, read_prompt_env};
    use std::path::PathBuf;

    #[test]
    fn trims_kernel_deleted_marker() {
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/usr/lib/firefox/firefox (deleted)")),
            PathBuf::from("/usr/lib/firefox/firefox")
        );
    }

    #[test]
    fn leaves_normal_paths_untouched() {
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/usr/bin/arch")),
            PathBuf::from("/usr/bin/arch")
        );
    }

    #[test]
    fn only_trims_a_trailing_marker() {
        // A real path component that merely contains the word must survive.
        assert_eq!(
            strip_deleted_suffix(PathBuf::from("/opt/my (deleted) tool/bin")),
            PathBuf::from("/opt/my (deleted) tool/bin")
        );
    }

    #[test]
    fn wayland_environment_keeps_the_target_session_id() {
        let env = select_prompt_env(
            b"WAYLAND_DISPLAY=wayland-1\0XDG_RUNTIME_DIR=/run/user/1000\0XDG_SESSION_ID=3\0IGNORED=value\0",
        );

        assert_eq!(env.get("XDG_SESSION_ID").map(String::as_str), Some("3"));
        assert!(!env.contains_key("IGNORED"));
    }

    #[test]
    fn prompt_environment_keeps_display_only_pi_context() {
        let env = select_prompt_env(
            b"PI_SESSION_ID=0193f2a1-7c1e-7b55-9d0e-1f2a3b4c5d6e\0PI_TOOL=bash\0PI_OTHER=x\0",
        );

        assert_eq!(
            env.get("PI_SESSION_ID").map(String::as_str),
            Some("0193f2a1-7c1e-7b55-9d0e-1f2a3b4c5d6e")
        );
        assert_eq!(env.get("PI_TOOL").map(String::as_str), Some("bash"));
        assert!(!env.contains_key("PI_OTHER"));
    }

    #[test]
    fn parse_environ_keeps_valid_utf8_pairs() {
        let env = parse_environ(b"WAYLAND_DISPLAY=wayland-1\0NO_EQUALS\0BAD=\xff\0EMPTY=\0");

        assert_eq!(
            env.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-1")
        );
        assert_eq!(env.get("EMPTY").map(String::as_str), Some(""));
        assert!(!env.contains_key("NO_EQUALS"));
        assert!(!env.contains_key("BAD"));
    }

    #[test]
    fn executable_identity_produces_a_stable_policy_subject() {
        let identity = ProcessIdentity::from_executable(41, PathBuf::from("/usr/bin/head"));

        assert_eq!(identity.pid, 41);
        assert_eq!(
            identity.subject().executable,
            PathBuf::from("/usr/bin/head")
        );
        assert_eq!(identity.command, vec!["/usr/bin/head".to_string()]);
        assert!(identity.ancestor_processes.is_empty());
    }

    #[test]
    fn unknown_identity_produces_an_unknown_policy_subject() {
        let identity = ProcessIdentity::unknown(42);

        assert_eq!(identity.pid, 42);
        assert_eq!(identity.subject().executable, PathBuf::from("unknown"));
        assert!(identity.command.is_empty());
        assert!(identity.ancestors.is_empty());
        assert!(identity.ancestor_processes.is_empty());
    }

    #[cfg(coverage)]
    #[test]
    fn coverage_procfs_stubs_do_not_touch_proc() {
        assert!(inspect_process(999_999).is_err());
        assert!(read_prompt_env(999_999).is_empty());
    }
}
