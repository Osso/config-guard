use super::{exe_subject, parse_osso_config, subject, subject_with_ancestor};
use config_guard::policy::{Decision, Policy};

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
