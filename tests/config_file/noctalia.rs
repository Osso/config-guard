use super::{parse_osso_config, subject};
use config_guard::policy::{AccessKind, Decision, Policy};

#[test]
fn osso_config_leaves_niri_configuration_unprotected() {
    let policy = Policy::new(parse_osso_config());
    for reader in ["node", "python3", "sed", "bash"] {
        for path in [
            "/home/osso/.config/niri/config.kdl",
            "/home/osso/.config/niri/noctalia.kdl",
            "/home/osso/.config/niri/sedKuZcGZ",
            "/home/osso/.config/niri/other.kdl",
        ] {
            for access in [
                AccessKind::Read,
                AccessKind::Write,
                AccessKind::DestructiveWrite,
            ] {
                assert_eq!(
                    policy.decide(&subject(reader), path, access),
                    Decision::Allow,
                    "{reader} {access:?} {path}"
                );
            }
        }
    }
}

#[test]
fn osso_config_shares_noctalia_colors() {
    let policy = Policy::new(parse_osso_config());
    for reader in ["node", "python3", "sed", "bash"] {
        for access in [
            AccessKind::Read,
            AccessKind::Write,
            AccessKind::DestructiveWrite,
        ] {
            assert_eq!(
                policy.decide(
                    &subject(reader),
                    "/home/osso/.config/noctalia/colors.json",
                    access
                ),
                Decision::Allow,
                "{reader} {access:?} colors.json"
            );
            assert!(matches!(
                policy.decide(
                    &subject(reader),
                    "/home/osso/.config/noctalia/colors.json.bak",
                    access
                ),
                Decision::Prompt { .. }
            ));
        }
    }
}

#[test]
fn osso_config_keeps_noctalia_configuration_protected() {
    let policy = Policy::new(parse_osso_config());
    for access in [
        AccessKind::Read,
        AccessKind::Write,
        AccessKind::DestructiveWrite,
    ] {
        assert!(matches!(
            policy.decide(
                &subject("node"),
                "/home/osso/.config/noctalia/settings.json",
                access
            ),
            Decision::Prompt { .. }
        ));
    }
}
