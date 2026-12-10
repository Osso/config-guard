#[path = "config_file/claude.rs"]
mod claude;
#[path = "config_file/curseforge.rs"]
mod curseforge;
#[path = "config_file/firefox.rs"]
mod firefox;
#[path = "config_file/kube_git.rs"]
mod kube_git;
#[path = "config_file/noctalia.rs"]
mod noctalia;
#[path = "config_file/policy_file.rs"]
mod policy_file;
#[path = "config_file/workflows.rs"]
mod workflows;

use config_guard::policy::{Decision, DecisionReason, Policy, PolicyConfig, ProcessSubject};
use std::path::PathBuf;

#[test]
fn osso_config_shares_telemetry_off_switch_and_denies_data_access() {
    use config_guard::policy::AccessKind::{Read, Write};
    let policy = Policy::new(parse_osso_config());
    let compiler = "/usr/lib/go/pkg/tool/linux_amd64/compile";
    let mode = "/home/osso/.config/go/telemetry/mode";
    let client = ProcessSubject {
        ancestors: vec![PathBuf::from("/usr/lib/go/bin/go")],
        ..exe_subject(compiler)
    };
    assert_eq!(policy.decide(&client, mode, Read), Decision::Allow);
    assert!(matches!(
        policy.decide(&client, mode, Write),
        Decision::Prompt { .. }
    ));
    for reader in [
        exe_subject(compiler),
        exe_subject("/usr/lib/go/bin/gofmt"),
        exe_subject("/usr/lib/go/pkg/tool/linux_amd64/vet"),
    ] {
        assert_eq!(policy.decide(&reader, mode, Read), Decision::Allow);
        assert!(matches!(
            policy.decide(&reader, mode, Write),
            Decision::Prompt { .. }
        ));
    }
    for reader in [exe_subject("/usr/lib/go/bin/go"), client, subject("cat")] {
        for access in [Read, Write] {
            assert_eq!(
                policy.decide(
                    &reader,
                    "/home/osso/.config/go/telemetry/local/weekends",
                    access
                ),
                Decision::Deny
            );
        }
    }
}

#[test]
fn osso_config_leaves_nanorc_unprotected() {
    use config_guard::policy::AccessKind::{DestructiveWrite, Read, Write};
    let policy = Policy::new(parse_osso_config());
    for reader in ["node", "python3", "sed", "bash"] {
        for access in [Read, Write, DestructiveWrite] {
            assert_eq!(
                policy.decide(&subject(reader), "/home/osso/.config/nano/nanorc", access),
                Decision::Allow
            );
            assert!(matches!(
                policy.decide(
                    &subject(reader),
                    "/home/osso/.config/nano/other-state",
                    access
                ),
                Decision::Prompt { .. }
            ));
        }
    }
}

#[test]
fn osso_config_leaves_gvfs_metadata_unprotected() {
    use config_guard::policy::AccessKind::{DestructiveWrite, Read, Write};
    let policy = Policy::new(parse_osso_config());
    for reader in ["node", "python3", "godot", "cat"] {
        for path in [
            "/home/osso/.local/share/gvfs-metadata/root",
            "/home/osso/.local/share/gvfs-metadata/root-12345678.log",
        ] {
            for access in [Read, Write, DestructiveWrite] {
                assert_eq!(
                    policy.decide(&subject(reader), path, access),
                    Decision::Allow
                );
            }
        }
        assert!(matches!(
            policy.decide(
                &subject(reader),
                "/home/osso/.local/share/rtk/config.json",
                Read
            ),
            Decision::Prompt { .. }
        ));
    }
}

#[test]
fn osso_config_file_parses() {
    parse_osso_config();
}

#[test]
fn osso_config_allows_known_owner() {
    let policy = Policy::new(parse_osso_config());
    let subject = subject("kubectl");

    let decision = policy.decide(
        &subject,
        "/home/osso/.kube/config",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_all_access_to_networkmanager_dispatcher_scripts() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/etc/NetworkManager/dispatcher.d",
        "/etc/NetworkManager/dispatcher.d/90-disable-wifi-powersave",
    ] {
        for access in [
            config_guard::policy::AccessKind::Read,
            config_guard::policy::AccessKind::Write,
            config_guard::policy::AccessKind::DestructiveWrite,
        ] {
            let decision = policy.decide(&subject("bash"), path, access);

            assert_eq!(
                decision,
                Decision::Allow,
                "bash {access:?} should access {path}"
            );
        }
    }
}

#[test]
fn osso_config_keeps_other_networkmanager_paths_owned() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/etc/NetworkManager/NetworkManager.conf",
        "/etc/NetworkManager/conf.d/wifi.conf",
    ] {
        let decision = policy.decide(
            &subject("bash"),
            path,
            config_guard::policy::AccessKind::Read,
        );

        assert!(
            matches!(decision, Decision::Prompt { .. }),
            "bash read should prompt for {path}"
        );
    }
}

#[test]
fn osso_config_allows_installed_pi_rust_state_access() {
    use config_guard::policy::AccessKind::{Read, Write};
    let policy = Policy::new(parse_osso_config());
    let pi_rust = exe_subject("/home/osso/.local/bin/pi-rust");
    let old_pi = exe_subject("/home/osso/.local/share/pi/pi");

    for path in [
        "/home/osso/.local/state/pi/control.sqlite",
        "/home/osso/.local/state/pi/control.sqlite-wal",
        "/home/osso/.local/state/pi/sessions/x.jsonl",
    ] {
        for access in [Read, Write] {
            assert_eq!(
                policy.decide(&pi_rust, path, access),
                Decision::Allow,
                "pi-rust {access:?} {path}"
            );
        }
    }
    for access in [Read, Write] {
        assert!(
            matches!(
                policy.decide(
                    &old_pi,
                    "/home/osso/.local/state/pi/sessions/x.jsonl",
                    access
                ),
                Decision::Prompt { .. }
            ),
            "old pi {access:?}"
        );
    }
}

#[test]
fn osso_config_allows_observed_control_db_clients() {
    let policy = Policy::new(parse_osso_config());
    let read = config_guard::policy::AccessKind::Read;
    let write = config_guard::policy::AccessKind::Write;
    let control_db = "/home/osso/.local/state/pi/control.sqlite";
    let clients = [
        exe_subject(
            "/home/osso/.local/share/uv/python/cpython-3.12.12-linux-x86_64-gnu/bin/python3.12",
        ),
        exe_subject("/usr/bin/python3.14"),
        exe_subject("/usr/bin/node"),
        exe_subject("/usr/bin/sqlite3"),
        exe_subject("/home/osso/.local/bin/bun"),
    ];

    for path in [
        control_db,
        "/home/osso/.local/state/pi/control.sqlite-wal",
        "/home/osso/.local/state/pi/control.sqlite-shm",
    ] {
        for access in [read, write] {
            for client in &clients {
                assert_eq!(
                    policy.decide(client, path, access),
                    Decision::Allow,
                    "{} {path}",
                    client.executable.display()
                );
            }
            assert!(
                matches!(
                    policy.decide(&subject("cat"), path, access),
                    Decision::Prompt { .. }
                ),
                "cat {path}"
            );
        }
    }

    let node = exe_subject("/usr/bin/node");
    assert!(matches!(
        policy.decide(
            &node,
            control_db,
            config_guard::policy::AccessKind::DestructiveWrite
        ),
        Decision::Prompt { .. }
    ));
    assert!(matches!(
        policy.decide(&node, "/home/osso/.local/state/pi/other.json", read),
        Decision::Prompt { .. }
    ));
}

#[test]
fn osso_config_allows_generic_node_to_read_pi_installation() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("node"),
        "/home/osso/.local/share/pi/package.json",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_prompts_for_dev_tool_reading_sensitive_config() {
    let policy = Policy::new(parse_osso_config());
    let subject = subject("codex");

    let decision = policy.decide(
        &subject,
        "/home/osso/.config/github-cli/config.json",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(
        decision,
        Decision::Prompt {
            reason: DecisionReason::SensitiveReadByDevTool,
            default: Box::new(Decision::Allow),
            scope: std::path::PathBuf::from("/home/osso/.config/github-cli"),
        }
    );
}

#[test]
fn osso_config_allows_pi_launched_gcloud_python() {
    let policy = Policy::new(parse_osso_config());
    let read = config_guard::policy::AccessKind::Read;
    let write = config_guard::policy::AccessKind::Write;
    let active_config = "/home/osso/.config/gcloud/active_config";
    let pi = "/home/osso/.local/bin/pi-rust";

    for access in [read, write] {
        assert_eq!(
            policy.decide(
                &subject_with_ancestor("python3.14", pi),
                active_config,
                access
            ),
            Decision::Allow
        );
        assert!(matches!(
            policy.decide(&subject("python3.14"), active_config, access),
            Decision::Prompt { .. }
        ));
        assert!(matches!(
            policy.decide(&subject_with_ancestor("node", pi), active_config, access),
            Decision::Prompt { .. }
        ));
        assert!(matches!(
            policy.decide(
                &subject_with_ancestor("python3.14", "/home/osso/.local/share/pi/pi"),
                active_config,
                access
            ),
            Decision::Prompt { .. }
        ));
    }
}

#[test]
fn osso_config_allows_codex_desktop_electron_for_codex_state() {
    let policy = Policy::new(parse_osso_config());
    let subject = ProcessSubject {
        executable: PathBuf::from("/opt/codex-desktop/electron"),
        command: vec!["/opt/codex-desktop/electron".to_string()],
        ancestors: Vec::new(),
    };

    for path in [
        "/home/osso/.config/Codex/Cookies-journal",
        "/home/osso/.local/state/codex-update-manager/state.json",
    ] {
        let decision = policy.decide(&subject, path, config_guard::policy::AccessKind::Read);

        assert_eq!(decision, Decision::Allow);
    }
}

#[test]
fn osso_config_allows_systemd_sleep_config_readers() {
    let policy = Policy::new(parse_osso_config());

    for reader in ["systemd-logind", "systemd-sleep"] {
        let decision = policy.decide(
            &subject(reader),
            "/etc/systemd/sleep.conf",
            config_guard::policy::AccessKind::Read,
        );

        assert_eq!(decision, Decision::Allow);
    }
}

#[test]
fn osso_config_allows_firefox_resolver_reads_after_replacement() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("firefox"),
        "/etc/resolv.conf (deleted)",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_non_owner_wow_sim_state_write() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("cp"),
        "/home/osso/.local/share/wow-sim/SavedVariables/Blizzard_AddOnList.lua",
        config_guard::policy::AccessKind::Write,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_generic_node_to_read_zed_state() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("node"),
        "/home/osso/.local/share/zed/db/0-stable/db.sqlite",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_syncthing_cli_config_reads() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/home/osso/.config/syncthing-cli/config.json",
        "/home/osso/.config/syncthing/config.xml",
    ] {
        let decision = policy.decide(
            &subject("syncthing-cli"),
            path,
            config_guard::policy::AccessKind::Read,
        );

        assert_eq!(
            decision,
            Decision::Allow,
            "syncthing-cli should read {path}"
        );
    }
}

#[test]
fn osso_config_allows_firefox_backup_sqlite_only_with_backup_ancestor() {
    let policy = Policy::new(parse_osso_config());
    let path = "/home/osso/.local/share/firefox-backup/current/cookies.sqlite";

    let allowed = policy.decide(
        &subject_with_ancestor("sqlite3", "/usr/bin/firefox-profile-backup"),
        path,
        config_guard::policy::AccessKind::Write,
    );
    let untrusted = policy.decide(
        &subject_with_ancestor("sqlite3", "/usr/bin/bash"),
        path,
        config_guard::policy::AccessKind::Write,
    );

    assert_eq!(allowed, Decision::Allow);
    assert!(matches!(untrusted, Decision::Prompt { .. }));
}

#[test]
fn osso_config_allows_firefox_backup_systemd_executor_with_systemd_ancestor() {
    let policy = Policy::new(parse_osso_config());
    let path = "/home/osso/.local/share/firefox-backup/current/cookies.sqlite";

    let allowed = policy.decide(
        &subject_with_ancestor("systemd-executor", "/usr/lib/systemd/systemd"),
        path,
        config_guard::policy::AccessKind::Write,
    );
    let untrusted = policy.decide(
        &subject_with_ancestor("systemd-executor", "/usr/bin/bash"),
        path,
        config_guard::policy::AccessKind::Write,
    );

    assert_eq!(allowed, Decision::Allow);
    assert!(matches!(untrusted, Decision::Prompt { .. }));
}

#[test]
fn osso_config_keeps_ad_hoc_tools_prompted_for_explicit_protected_paths() {
    let policy = Policy::new(parse_osso_config());

    for (tool, path, access) in [
        (
            "cp",
            "/etc/config-guard/config.toml",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "cp",
            "/var/lib/pacman/local/example/desc",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "rg",
            "/home/osso/.config/chromium/Local State",
            config_guard::policy::AccessKind::Read,
        ),
    ] {
        assert!(
            matches!(
                policy.decide(&subject(tool), path, access),
                Decision::Prompt { .. }
            ),
            "{tool} should still prompt for {path}",
        );
    }
}

#[test]
fn osso_config_allows_non_owner_access_to_thunar_config() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("cp"),
        "/home/osso/.config/Thunar/uca.xml",
        config_guard::policy::AccessKind::Write,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_unlisted_paths_inside_monitored_roots() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/home/osso/.config/dconf/user",
        "/home/osso/.local/share/unlisted-app/state.db",
        "/home/osso/.local/state/unlisted-app/state.json",
        "/etc/example.conf",
        "/var/lib/unlisted-app/state.db",
        "/var/log/unlisted-app.log",
    ] {
        let decision = policy.decide(
            &subject("cp"),
            path,
            config_guard::policy::AccessKind::Write,
        );

        assert_eq!(decision, Decision::Allow, "{path} should be unowned");
    }
}

#[test]
fn osso_config_guards_db_credential_dirs() {
    let policy = Policy::new(parse_osso_config());

    let cases = [
        ("mysql-gc", "/home/osso/.config/mysql-gc/prod.cnf"),
        (
            "mariadb-mysql-cdc",
            "/home/osso/.config/mariadb-mysql-cdc/config.json",
        ),
    ];

    for (owner, path) in cases {
        // The owning tool reads its own credentials without a prompt.
        assert_eq!(
            policy.decide(
                &subject(owner),
                path,
                config_guard::policy::AccessKind::Read
            ),
            Decision::Allow,
            "{owner} should access its own credentials",
        );

        // A dev tool reading the same credentials must prompt.
        assert!(
            matches!(
                policy.decide(
                    &subject("claude"),
                    path,
                    config_guard::policy::AccessKind::Read
                ),
                Decision::Prompt {
                    reason: DecisionReason::SensitiveReadByDevTool,
                    ..
                }
            ),
            "dev tool reading {path} should prompt",
        );
    }
}

fn parse_osso_config() -> PolicyConfig {
    toml::from_str(include_str!("../config/osso.toml")).expect("config/osso.toml should parse")
}

fn subject(name: &str) -> ProcessSubject {
    ProcessSubject {
        executable: PathBuf::from(format!("/usr/bin/{name}")),
        command: vec![name.to_string()],
        ancestors: Vec::new(),
    }
}

fn exe_subject(executable: &str) -> ProcessSubject {
    ProcessSubject {
        executable: PathBuf::from(executable),
        command: Vec::new(),
        ancestors: Vec::new(),
    }
}

fn subject_with_ancestor(name: &str, ancestor: &str) -> ProcessSubject {
    ProcessSubject {
        executable: PathBuf::from(format!("/usr/bin/{name}")),
        command: vec![name.to_string()],
        ancestors: vec![PathBuf::from(ancestor)],
    }
}
