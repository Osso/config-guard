#[path = "config_file/curseforge.rs"]
mod curseforge;
#[path = "config_file/firefox.rs"]
mod firefox;
#[path = "config_file/noctalia.rs"]
mod noctalia;
#[path = "config_file/policy_file.rs"]
mod policy_file;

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
fn osso_config_keeps_compose_buildx_kube_config_access_prompted() {
    use config_guard::policy::AccessKind::{DestructiveWrite, Read, Write};
    let policy = Policy::new(parse_osso_config());
    let buildx = "/usr/lib/docker/cli-plugins/docker-buildx";
    let compose = "/usr/lib/docker/cli-plugins/docker-compose";
    let client = ProcessSubject {
        ancestors: vec![PathBuf::from(compose)],
        ..exe_subject(buildx)
    };
    let kube_config = "/home/osso/.kube/config";
    assert!(matches!(
        policy.decide(&client, kube_config, Read),
        Decision::Prompt { .. }
    ));
    for access in [Write, DestructiveWrite] {
        assert!(matches!(
            policy.decide(&client, kube_config, access),
            Decision::Prompt { .. }
        ));
    }
    for other in [
        exe_subject(buildx),
        exe_subject(compose),
        subject_with_ancestor("node", compose),
    ] {
        assert!(matches!(
            policy.decide(&other, kube_config, Read),
            Decision::Prompt { .. }
        ));
    }
    assert!(matches!(
        policy.decide(&client, "/home/osso/.kube/other-config", Read),
        Decision::Prompt { .. }
    ));
}

#[test]
fn osso_config_allows_flux_to_read_kube_config() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("flux"),
        "/home/osso/.kube/config",
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_k9s_to_read_kube_config_and_write_discovery_cache() {
    let policy = Policy::new(parse_osso_config());

    for (path, access) in [
        (
            "/home/osso/.kube/config",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "/home/osso/.kube/cache/discovery/do-nyc1-gc-kubernetes/serverresources.json",
            config_guard::policy::AccessKind::Write,
        ),
    ] {
        let decision = policy.decide(&subject("k9s"), path, access);

        assert_eq!(decision, Decision::Allow, "k9s should access {path}");
    }
}

#[test]
fn osso_config_allows_git_to_read_tracked_credential_trees() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/home/osso/.config/gc/token.json",
        "/home/osso/.config/gmail-cli/tokens.json",
    ] {
        let decision = policy.decide(
            &subject("git"),
            path,
            config_guard::policy::AccessKind::Read,
        );

        assert_eq!(decision, Decision::Allow, "git should read {path}");
    }
}

#[test]
fn osso_config_prompts_for_git_writes_to_tracked_credential_trees() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/home/osso/.config/gc/token.json",
        "/home/osso/.config/gmail-cli/tokens.json",
    ] {
        let decision = policy.decide(
            &subject("git"),
            path,
            config_guard::policy::AccessKind::Write,
        );

        assert!(
            matches!(decision, Decision::Prompt { .. }),
            "git write should prompt for {path}"
        );
    }
}

#[test]
fn osso_config_prompts_for_git_helpers_on_tracked_credential_trees() {
    let policy = Policy::new(parse_osso_config());

    for helper in ["git-remote-http", "git-remote-https"] {
        let decision = policy.decide(
            &subject(helper),
            "/home/osso/.config/gc/token.json",
            config_guard::policy::AccessKind::Read,
        );

        assert!(
            matches!(decision, Decision::Prompt { .. }),
            "{helper} read should prompt"
        );
    }
}

#[test]
fn osso_config_does_not_extend_git_access_to_adjacent_paths() {
    let policy = Policy::new(parse_osso_config());

    let decision = policy.decide(
        &subject("git"),
        "/home/osso/.config/gcloud/configurations/config_default",
        config_guard::policy::AccessKind::Read,
    );

    assert!(matches!(decision, Decision::Prompt { .. }));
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
fn osso_config_allows_claude_spawned_bash_for_claude_config() {
    let policy = Policy::new(parse_osso_config());
    let subject = subject_with_ancestor("bash", "/home/osso/.local/share/claude/versions/2.1.177");

    let decision = policy.decide(
        &subject,
        "/home/osso/.config/claude/sessions/3653421.json",
        config_guard::policy::AccessKind::Write,
    );

    assert_eq!(decision, Decision::Allow);
}

#[test]
fn osso_config_allows_claude_spawned_snapshot_helpers() {
    let policy = Policy::new(parse_osso_config());
    let snapshot_path =
        "/home/osso/.config/claude/shell-snapshots/snapshot-bash-1781545515454-oh36tk.sh";

    for helper in ["bash", "cat", "head"] {
        let subject =
            subject_with_ancestor(helper, "/home/osso/.local/share/claude/versions/2.1.177");

        let decision = policy.decide(
            &subject,
            snapshot_path,
            config_guard::policy::AccessKind::Write,
        );

        assert_eq!(decision, Decision::Allow);
    }
}

#[test]
fn osso_config_allows_claude_spawned_zsh_to_read_snapshots() {
    let policy = Policy::new(parse_osso_config());
    let snapshot_path =
        "/home/osso/.config/claude/shell-snapshots/snapshot-zsh-1791494133509-08yynw.sh";

    let claude_zsh = policy.decide(
        &subject_with_ancestor("zsh", "/home/osso/.local/share/claude/versions/2.1.293"),
        snapshot_path,
        config_guard::policy::AccessKind::Read,
    );
    let other_zsh = policy.decide(
        &subject("zsh"),
        snapshot_path,
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(claude_zsh, Decision::Allow);
    assert!(matches!(other_zsh, Decision::Prompt { .. }));
}

#[test]
fn osso_config_allows_any_reader_for_non_secret_claude_files() {
    let policy = Policy::new(parse_osso_config());

    for path in [
        "/home/osso/.config/claude/.active-profile",
        "/home/osso/.config/claude/settings.json",
        "/home/osso/.config/claude/.git/info/exclude",
    ] {
        for reader in ["node", "cat", "rg", "claude-cli"] {
            let decision = policy.decide(
                &subject(reader),
                path,
                config_guard::policy::AccessKind::Read,
            );
            assert_eq!(decision, Decision::Allow, "{reader} reading {path}");
        }

        let write = policy.decide(
            &subject("node"),
            path,
            config_guard::policy::AccessKind::Write,
        );
        assert!(
            matches!(write, Decision::Prompt { .. }),
            "node writing {path}"
        );
    }
}

#[test]
fn osso_config_allows_observed_claude_credential_readers() {
    let policy = Policy::new(parse_osso_config());
    let read = config_guard::policy::AccessKind::Read;
    let write = config_guard::policy::AccessKind::Write;
    let pi = exe_subject("/home/osso/.local/bin/pi-rust");
    let node = exe_subject("/usr/bin/node");
    let default_credentials = "/home/osso/.config/claude/default.credentials.json";
    let gc_credentials = "/home/osso/.config/claude/gc.credentials.json";
    let agent_credentials = "/home/osso/.config/claude/claude-agent.credentials.json";
    let alessio_credentials = "/home/osso/.config/claude/alessio.credentials.json";
    let gc_alessio_credentials = "/home/osso/.config/claude/gc-alessio.credentials.json";
    let main_credentials = "/home/osso/.config/claude/.credentials.json";
    let writeback_temp = "/home/osso/.config/claude/.bridge-credentials-Ab12Cd/credentials.json";
    let named = [
        default_credentials,
        gc_credentials,
        agent_credentials,
        alessio_credentials,
        gc_alessio_credentials,
    ];
    let bridge_read = [
        default_credentials,
        gc_credentials,
        agent_credentials,
        alessio_credentials,
        gc_alessio_credentials,
        main_credentials,
    ];

    for reader in [&pi, &node] {
        for path in bridge_read {
            assert_eq!(policy.decide(reader, path, read), Decision::Allow, "{path}");
        }
        for path in named.into_iter().chain([writeback_temp]) {
            assert_eq!(
                policy.decide(reader, path, write),
                Decision::Allow,
                "write {path}"
            );
        }
        assert!(
            matches!(
                policy.decide(reader, main_credentials, write),
                Decision::Prompt { .. }
            ),
            "write {main_credentials}"
        );
    }
    assert!(matches!(
        policy.decide(&subject("python3.14"), writeback_temp, write),
        Decision::Prompt { .. }
    ));

    let old_pi = exe_subject("/home/osso/.local/share/pi/pi");
    for access in [read, write] {
        assert!(
            matches!(
                policy.decide(&old_pi, default_credentials, access),
                Decision::Prompt { .. }
            ),
            "old pi {access:?} {default_credentials}"
        );
    }

    for other in ["python3.14", "rg", "cat"] {
        for path in bridge_read {
            assert!(
                matches!(
                    policy.decide(&subject(other), path, read),
                    Decision::Prompt { .. }
                ),
                "{other} reading {path}"
            );
        }
    }
}

#[test]
fn osso_config_allows_shell_zstd_transcript_reads_only() {
    use config_guard::policy::AccessKind::{Read, Write};
    let policy = Policy::new(parse_osso_config());
    let archiver = subject_with_ancestor("zstd", "/usr/bin/bash");
    let transcript = "/home/osso/.config/claude/projects/-syncthing-Sync-Projects-world-of-osso-game-engine/bcb1b33b-9179-4690-bf3f-e021d24a9ed2.jsonl";
    assert_eq!(policy.decide(&archiver, transcript, Read), Decision::Allow);
    assert!(matches!(
        policy.decide(&archiver, transcript, Write),
        Decision::Prompt { .. }
    ));
    assert!(matches!(
        policy.decide(&subject("zstd"), transcript, Read),
        Decision::Prompt { .. }
    ));
    assert!(matches!(
        policy.decide(
            &archiver,
            "/home/osso/.config/claude/default.credentials.json",
            Read
        ),
        Decision::Prompt { .. }
    ));
}

#[test]
fn osso_config_allows_pi_claude_transcripts_and_bash_session_records() {
    let policy = Policy::new(parse_osso_config());
    let read = config_guard::policy::AccessKind::Read;
    let write = config_guard::policy::AccessKind::Write;
    let transcript = "/home/osso/.config/claude/projects/-home-osso-Repos-pi/79e76cab-228b-434c-bcca-2844da811613.jsonl";
    let session_record = "/home/osso/.config/claude/sessions/3238644.json";

    for access in [read, write] {
        assert_eq!(
            policy.decide(
                &exe_subject("/home/osso/.local/bin/pi-rust"),
                transcript,
                access
            ),
            Decision::Allow
        );
        assert!(matches!(
            policy.decide(
                &exe_subject("/home/osso/.local/share/pi/pi"),
                transcript,
                access
            ),
            Decision::Prompt { .. }
        ));
        assert_eq!(
            policy.decide(&subject("bash"), session_record, access),
            Decision::Allow
        );
        assert!(matches!(
            policy.decide(&subject("cat"), transcript, access),
            Decision::Prompt { .. }
        ));
        assert!(matches!(
            policy.decide(&subject("cat"), session_record, access),
            Decision::Prompt { .. }
        ));
    }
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
fn osso_config_allows_jq_for_claude_config_only_with_trusted_ancestor() {
    let policy = Policy::new(parse_osso_config());
    let session_path = "/home/osso/.config/claude/projects/-home-osso-Repos-codex/session.jsonl";

    let allowed = policy.decide(
        &subject_with_ancestor("jq", "/usr/bin/codex"),
        session_path,
        config_guard::policy::AccessKind::Read,
    );
    let untrusted = policy.decide(
        &subject_with_ancestor("jq", "/usr/bin/bash"),
        session_path,
        config_guard::policy::AccessKind::Read,
    );

    assert_eq!(allowed, Decision::Allow);
    assert!(matches!(untrusted, Decision::Prompt { .. }));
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
fn osso_config_allows_k9s_state_access() {
    let policy = Policy::new(parse_osso_config());

    for (path, access) in [
        (
            "/home/osso/.local/share/k9s/clusters/do-nyc1-gc-kubernetes/do-nyc1-gc-kubernetes/config.yaml",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "/home/osso/.local/share/k9s/clusters/do-nyc1-gc-kubernetes/do-nyc1-gc-kubernetes/config.yaml",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "/home/osso/.local/state/k9s/k9s.log",
            config_guard::policy::AccessKind::Write,
        ),
    ] {
        let decision = policy.decide(&subject("k9s"), path, access);

        assert_eq!(decision, Decision::Allow);
    }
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
fn osso_config_allows_observed_application_workflows() {
    let policy = Policy::new(parse_osso_config());

    let cases = [
        (
            "claude-bash-hoo",
            "/home/osso/.config/claude-bash-hook/hostrun.toml",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "php",
            "/home/osso/.config/composer/auth.json",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "groundcover-cli",
            "/home/osso/.config/groundcover/config.json",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "Enpass",
            "/home/osso/.config/sinew.in/Enpass.conf.lock",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "chrome_crashpad_handler",
            "/home/osso/.config/chromium/Crash",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "chrome_crashpad_handler",
            "/home/osso/.config/vivaldi/Crash",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "firefox-profile-backup",
            "/home/osso/.local/share/firefox-backup/.tmp/key4.db",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "tradebot",
            "/home/osso/.local/share/tradebot/tradebot.sqlite3-journal",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "tradebot-desktop",
            "/home/osso/.local/share/tradebot/tradebot.sqlite3",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "tradebot-desktop",
            "/home/osso/.local/share/mime/mime.cache",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "WebKitNetworkProcess",
            "/home/osso/.local/share/com.ossonet.tradebot.performance/hsts-storage.sqlite",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "containerd",
            "/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256/test",
            config_guard::policy::AccessKind::Write,
        ),
    ];

    for (owner, path, access) in cases {
        assert_eq!(
            policy.decide(&subject(owner), path, access),
            Decision::Allow,
            "{owner} should access {path}",
        );
    }
}

#[test]
fn osso_config_allows_observed_system_workflows() {
    let policy = Policy::new(parse_osso_config());

    let cases = [
        (
            "utempter",
            "/var/log/wtmp",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "systemd-xdg-autostart-generator",
            "/etc/xdg/autostart/blueman.desktop",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "30-systemd-environment-d-generator",
            "/etc/environment",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "appfw",
            "/etc/appfw/rules.d/defaults.toml",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "sudo",
            "/etc/sudo.conf",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "sudo",
            "/etc/sudoers",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "sudo",
            "/etc/pam.d/system-auth",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "runuser",
            "/etc/pam.d/runuser",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "runuser",
            "/var/lib/lastlog/lastlog2.db-journal",
            config_guard::policy::AccessKind::Write,
        ),
        (
            "quickshell",
            "/etc/pam.d/system-login",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "unix_chkpwd",
            "/etc/shadow",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "pacman-conf",
            "/etc/pacman.conf",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "pacman-conf",
            "/etc/pacman.d/mirrorlist",
            config_guard::policy::AccessKind::Read,
        ),
        (
            "sensors",
            "/etc/sensors3.conf",
            config_guard::policy::AccessKind::Read,
        ),
    ];

    for (owner, path, access) in cases {
        assert_eq!(
            policy.decide(&subject(owner), path, access),
            Decision::Allow,
            "{owner} should access {path}",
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
