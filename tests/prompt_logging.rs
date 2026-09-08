use config_guard::policy::{Decision, DecisionReason, ProcessSubject};
use config_guard::prompt::{CommandPrompt, Prompt, PromptRequest};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[test]
fn command_dispatch_logs_metadata_without_environment_or_arguments() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "emit_prompt", "--nocapture"])
        .env("CONFIG_GUARD_LOG_TEST_CHILD", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("config_guard_prompt backend=command"),
        "{stderr}"
    );
    assert!(stderr.contains("subject=\"/usr/bin/example\""));
    assert!(stderr.contains("path=\"/tmp/config\\nexample\""));
    assert!(stderr.contains("reason=CrossOwnerRead"));
    assert!(!stderr.contains("private-env-value"));
    assert!(!stderr.contains("private-argument"));
    assert_eq!(stderr.lines().count(), 1);
}

#[test]
fn emit_prompt() {
    if std::env::var_os("CONFIG_GUARD_LOG_TEST_CHILD").is_none() {
        return;
    }
    let subject = ProcessSubject {
        executable: PathBuf::from("/usr/bin/example"),
        command: vec!["private-argument".into()],
        ancestors: Vec::new(),
    };
    let request = PromptRequest {
        subject: &subject,
        target_path: Path::new("/tmp/config\nexample"),
        reason: DecisionReason::CrossOwnerRead,
        default_decision: Decision::Deny,
        env: HashMap::from([("TOKEN".into(), "private-env-value".into())]),
        authorization: None,
    };
    let prompt = CommandPrompt::new(PathBuf::from("/usr/bin/true"), Duration::from_secs(1));
    assert_eq!(prompt.ask(&request).unwrap(), Decision::Allow);
}
