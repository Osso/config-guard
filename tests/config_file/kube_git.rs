use super::{exe_subject, parse_osso_config, subject, subject_with_ancestor};
use config_guard::policy::{Decision, Policy, ProcessSubject};
use std::path::PathBuf;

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
