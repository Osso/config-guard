# Config Guard

Config Guard is an interactive policy monitor for sensitive configuration file access. Its source lives under `src/`, its local policy lives in `config/osso.toml`, and operational wiring lives in `config/config-guard.service`; implementation details belong in [the system wiki](../wiki/systems/config-guard.md).

## What it must do

Policy decisions:

- [x] Allow every access kind when the target path's final component is exactly `.gitignore`, before ownership, non-owner denial, shared-path, sensitive-path, or prompt rules; lookalike names such as `.gitignore.lock` remain governed normally.
- [x] Allow same-owner access to owned paths without prompting.
- [x] Require explicit executable or executable-prefix rules for versioned Claude binaries; matching the owner name alone must not implicitly allow them.
- [x] Let explicit owner allow rules take precedence over sensitive-path dev-tool prompts.
- [x] Let ancestor-aware executable-prefix rules allow spawned shell helpers only when the expected ancestor is present.
- [x] Let ancestor-aware subject rules allow helper binaries only when a trusted parent or ancestor is present.
- [x] Choose the most specific owned-path rule when multiple owned paths match.
- [x] Protect only explicitly listed `owned_paths`; generic descendants of monitored roots remain unowned and allowed when no other policy rule matches.
- [x] Allow configured shared paths for common desktop processes.
- [x] Let shared paths allow all subjects with `*`.
- [x] Enforce shared-path access kinds, including read-only shared paths.
- [x] Let owned paths allow all subjects with `*`.
- [x] Let an owned path opt into unconditional non-owner denial before shared-path and prompt rules.
- [x] Enforce unconditional non-owner denial in guard mode without invoking prompt or fail-open fallback.
- [x] Support file-prefix matching for shared paths when `path_prefix = true`.
- [x] Prompt on cross-owner reads with the configured fail-open default.
- [x] Prompt on cross-owner writes with a write-specific reason.
- [x] Prompt when configured dev tools read sensitive paths.
- [x] Apply an explicit prompt deny to the current event without mutating static or on-disk policy; runtime reuse is defined below.
- [x] Log each authd or command prompt dispatch to stderr as `config_guard_prompt`, including backend, escaped subject executable, target path, reason, and ancestor executable paths. Do not log environment, arguments, passwords, or file contents; cache hits and noninteractive defaults do not dispatch prompts. Dispatch logging does not assert that a dialog was displayed.
- [ ] Keep ad hoc copy operations against protected configuration trees out of durable allow policy unless a stable owner or workflow justifies them.

Audit and guard runtime:

- [x] In audit mode, log policy violations as `FORBID audit` lines for cross-owner access without denying the operation.
- [x] In audit-prompt mode, invoke the configured session prompt for policy Prompt decisions, log the user's decision as `FORBID audit-prompt`, and always allow the underlying access.
- [x] In guard mode, log policy violations as `FORBID guard` lines while invoking the configured prompt command for cross-owner access.
- [x] In guard mode, continue servicing watched-path permission events while a prompt is active so prompt helpers can read watched files without deadlocking the original access.
- [x] Wait up to 35 seconds for authd's bounded authorization-service response before applying the configured default decision.
- [x] Forward the target process's `XDG_SESSION_ID` so authd can verify and recover the exact locked session.
- [x] When the subject process environment has `PI_SESSION_ID` and/or `PI_TOOL`, append `Requested by pi session <id> (tool <tool>)` to the authd dialog detail. These values are display-only: the subject controls them, so drop control and bidirectional-override characters, cap each value at 64 characters, do not forward them to authd as environment, and never use them for policy decisions, grants, prompt-cache keys, or rule matching.
- [x] Keep `FORBID audit` specific to audit mode; guard violations use `FORBID guard`.
- [x] In guard mode, block an open when the prompt explicitly denies it.
- [x] Reuse ordinary Allow or Deny prompt answers for the same verified process generation, access kind, and reason across policy scopes.
- [x] Treat authd's explicit confirmation decline as an explicit Deny, but treat confirmation timeout or recovered unavailability as an uncached transient Deny for only the current request; transport and daemon errors retain the configured default behavior.
- [x] Before presenting each queued guard prompt, revalidate the verified process generation; if the process exited or the PID was reused, discard the stale prompt and apply the configured default to its pending events.
- [x] On an explicit Allow or Deny for a cross-owner helper, select the nearest verified process ancestor whose executable basename is configured as an owner anywhere in policy, then store a runtime-only ancestry decision keyed by the exact verified helper executable path and exact verified configured-owner ancestor executable path; apply it across all Config Guard protected scopes, including scopes with a different configured owner, and all later process generations and logical Pi sessions using that exact pair until Config Guard restarts.
- [x] Require a new prompt when no matching runtime ancestry decision exists; a different helper path, a different ancestor executable path even with the same basename, no configured-owner ancestor, an unverified ancestry chain, a default or transient decision, and Config Guard restart must not reuse it.
- [x] Do not cache ordinary prompt answers without verified process-generation identity or create ancestry decisions without both verified executable paths.
- [x] Watch multiple roots from one process.
- [x] Keep fanotify monitoring scope independent from policy ownership scope: broad monitored roots provide observation coverage but do not implicitly protect every descendant.
- [x] Canonicalize configured roots and exclusions before monitoring so scope filtering is independent of the service working directory and `..` spelling.
- [x] Expand configured roots with resolved direct symlink targets under `$HOME/.config` so logical configuration trees remain monitored across mount boundaries.
- [x] Include `$HOME/.ssh` and `$HOME/.kube` in both deployed audit and guard monitoring scopes.
- [x] Keep `$HOME/.kube` owned by `kubectl` with `flux` and `k9s` as explicit allowed subjects; monitoring scope does not grant ownership.
- [x] In audit mode, use mount notifications plus root/exclusion filtering so existing and future descendants on each marked mount are covered without recursive-mark races.
- [x] Document that submounts created after startup require a Config Guard restart because `FAN_MARK_MOUNT` does not follow later mounts.
- [x] Reject unsupported fanotify metadata versions instead of parsing an unknown ABI.
- [x] In audit mode, bind executable fallback identities to pidfs-backed pidfd process generations and fail explicitly when the kernel cannot provide that invariant; pair open/close identities by file object identity so PID reuse and renames cannot produce stale attribution.
- [x] In audit mode, preserve every read/write close classification present in each received close-event mask; the kernel may coalesce duplicate notifications, so log counts are not close-event or file-descriptor counts.
- [x] In audit mode, filter events outside configured roots even when they share a monitored mount.
- [x] In guard mode, walk watched directory trees without following symlinked directories.
- [x] In guard mode, skip excluded directories when marking watched trees.
- [x] Treat fanotify queue overflow or an invalid event descriptor as a fatal monitoring error instead of silently losing coverage.
- [x] Evaluate policy with an unknown subject when process inspection fails instead of bypassing the policy.
- [x] Make deployment explicitly select audit or guard mode, wait for systemd readiness, then check the selected mode, active process, restart count, and boot enablement.
- [x] Make guard service startup want `secrets-broker.service`.
- [x] Create `/run/config-guard/enforcing` only after guard readiness; audit mode must not create the marker.
- [x] Verify the selected service mode and marker presence or absence during deployment.
- [x] Default deployment to audit mode and provide explicit guard transition and audit rollback commands while documenting future-directory, fail-open, and post-write limitations.
- [x] Keep audit-prompt separate from the deployed audit service so dialog testing cannot enforce access.

Process identity:

- [x] Parse nul-separated command lines.
- [x] Treat empty command lines as empty vectors.
- [x] Parse `/proc/<pid>/comm` values with and without trailing newlines.
- [x] Ignore empty `/proc/<pid>/comm` values.
- [x] Parse process start time and parent PID from `/proc/<pid>/stat` when the command name contains spaces.
- [x] Reject malformed `/proc/<pid>/stat` values without a closing command name.
- [x] Use argv0 as the subject when the executable symlink cannot be read.
- [x] Construct an explicit unknown subject when process inspection cannot produce an identity.

Learning:

- [x] Learn the owning configuration root for subdirectories under `$HOME/.config`.
- [x] Treat `.ssh` as its own sensitive root.
- [x] Treat `.kube` as its own configuration root.
- [x] Treat `.codex` as its own configuration root.
- [x] Ignore paths outside known configuration roots.
- [x] Map symlinked configuration targets back to their logical configuration root.

Reconcile:

- [x] Keep configured directories.
- [x] Report unconfigured directories with matching binaries as association candidates.
- [x] Match association candidates with uppercase and scoped configuration directory names.
- [x] Report unconfigured directories without matching binaries as archive candidates.
- [x] Never archive the configured archive directory.
- [x] When `--apply` is used, move unconfigured archive candidates into the archive directory.
- [x] When `--apply` is used, append accepted associations to the policy config file.

Local policy file:

- [x] Parse `config/osso.toml`.
- [x] Allow known owners configured in `config/osso.toml`.
- [x] Share Claude project transcripts for read only by exact executable `/usr/bin/zstd` with `/usr/bin/bash` ancestor; transcript writes and credential reads remain prompted.
- [x] Deny access to `$HOME/.config/go/telemetry` data without prompting using owner `telemetry-disabled` and `deny_non_owner`; retain a more-specific Go-owned `mode` file shared for read by all subjects, so tools can honor the persisted `off` switch without dialogs. Non-Go writes to `mode` remain prompted.
- [x] Keep Docker Buildx access to `$HOME/.kube/config` prompted, including Compose-launched Buildx. Local Docker builds must avoid reading it instead of receiving a credential exception; preserve configured Kubernetes owners.
- [x] Leave `$HOME/.config/dconf` unprotected; it is shared desktop settings state, not credential material.
- [x] Leave `$HOME/.config/Thunar` unowned so non-owner access is allowed; retain existing Thunar allowances for shared desktop data.
- [x] Leave `$HOME/.local/share/wow-sim` unowned under the monitored `$HOME/.local/share` root so non-owner writes are allowed.
- [x] Allow `crashhelper` to read and write Firefox-owned configuration needed during startup.
- [x] Protect `$HOME/.local/share/firefox-backup` for owner `firefox-profile-backup`, allow `sqlite3` only with a `firefox-profile-backup` ancestor, and allow `systemd-executor` only with a `systemd` ancestor; matching subjects without the required ancestor remain prompted.
- [x] Share `$HOME/.config/config-guard/config.toml` for read access to all subjects while keeping writes to that file and reads or writes to adjacent files under the owned `$HOME/.config/config-guard` directory protected.
- [x] Allow `syncthing-cli` as a subject for both `$HOME/.config/syncthing-cli` and `$HOME/.config/syncthing`.
- [x] Share `$HOME/.config/openrouter` for read access by `claude-memory` while keeping writes and sibling configuration directories protected.
- [x] Temporarily allow subject `git` to read only `$HOME/.config/gc` and `$HOME/.config/gmail-cli` because their credential files are intentionally tracked in the Provisioning repository; do not allow Git helpers or broader sensitive-config access, and retire this exception when tracked credential storage is replaced by a workflow that does not require Git to open these files.
- [x] Protect `/var/lib/secrets-broker` as an owned credential store for `secrets-broker`, allow only `secrets-broker-admin` as an additional subject, and deny every other subject before prompt or fail-open handling; this strict denial remains separate from guard-mode prompt fallback.
- [x] Protect `$HOME/.config/curseforge` as an owned directory for `curseforge` with no additional allowed subjects and `deny_non_owner = true`; allow the owner all access kinds, deny listed non-owner processes before prompt or fail-open handling, and leave sibling paths unchanged.
- [x] Treat Unix directory mode `0700` and credential-file mode `0600` as the primary at-rest boundary for CurseForge credentials; Config Guard adds executable-path enforcement, not encryption, and does not set or validate those mode bits. The policy seed has global `fail_open = true`; when deployed in guard mode, this rule remains strict because its denial precedes prompt and fail-open handling, except for the global final-component `.gitignore` allow rule.
- [x] Leave `/etc/NetworkManager/dispatcher.d` and descendants unprotected for all subjects and access kinds through an explicit shared-path exception; keep `/etc/NetworkManager` and sibling subtrees owned and protected.
- [x] Keep broad ownership entries removed for `/etc`, `/var`, `/var/log`, `$HOME/.local/share`, and `$HOME/.local/state`; leave `$HOME/.local/share/uv` intentionally unowned and protect explicit sibling subtrees by listing them explicitly.
- [x] Prompt dev tools that read sensitive configured paths.
- [x] Allow Claude-spawned shell helpers for configured Claude paths when the Claude ancestor rule matches.
- [x] Allow Claude-spawned snapshot helpers covered by the local policy, including Claude-spawned `zsh` reading `$HOME/.config/claude/shell-snapshots`; `zsh` without a Claude ancestor remains prompted.
- [x] Share `$HOME/.local/state/pi/control.sqlite*` (database, `-wal`, `-shm`) for read and write by user-approved clients: uv-managed Python under `$HOME/.local/share/uv/python/`, `/usr/bin/python3.14`, `/usr/bin/node`, `/usr/bin/sqlite3`, and `$HOME/.local/bin/bun`; destructive writes, other `$HOME/.local/state/pi` files, and other subjects remain prompted.
- [x] Protect `$HOME/.local/state/pi` for owner `pi-rust`, the basename of the installed Pi executable `$HOME/.local/bin/pi-rust` (`$HOME/.local/bin/pi` is a symlink to it), so installed Pi reads and writes its state, including `control.sqlite` and `sessions/`, without prompting.
- [x] Share Claude bridge credentials for read only: `default.credentials.json`, `gc.credentials.json`, `claude-agent.credentials.json`, `alessio.credentials.json`, `gc-alessio.credentials.json`, and the live `.credentials.json` by exact executables `$HOME/.local/bin/pi-rust` and `/usr/bin/node`. The same executables may write the five named profile files and the bridge's atomic-writeback temp directories `$HOME/.config/claude/.bridge-credentials-*`. Writes to `.credentials.json` and other subjects remain prompted.
- [x] Share `$HOME/.config/claude/projects` for read and write by exact executable `$HOME/.local/bin/pi-rust` (Pi Claude bridge transcripts), and `$HOME/.config/claude/sessions` for read and write by `/usr/bin/bash`.
- [x] Share `$HOME/.config/gcloud` for read and write by `/usr/bin/python3.14` (the gcloud CLI interpreter) only with ancestor `$HOME/.local/bin/pi-rust`; Pi-less Python and other subjects remain prompted.
- [x] Share non-secret Claude config files `$HOME/.config/claude/.active-profile`, `settings.json`, and `.git/info/exclude` for read access by all subjects; writes stay protected and credential files (`*.credentials.json`) keep prompting dev tools.
- [x] Leave `$HOME/.config/niri` unowned, with no helper-specific exceptions; allow all access kinds to `$HOME/.config/nano/nanorc` for all subjects while keeping unrelated Nano files and other Noctalia configuration protected.
- [x] Allow all subjects to read, write, and replace `$HOME/.config/noctalia/colors.json` without prompting; keep neighboring Noctalia files protected.
- [x] Leave `$HOME/.local/share/gvfs-metadata` unowned for every subject and access kind; preserve explicitly protected sibling directories.

CLI and deployment:

- [x] Provide `audit`, `audit-prompt`, `guard`, `reconcile`, and `test-prompt` subcommands.
- [x] Require at least one `--path` for `audit`, `audit-prompt`, and `guard`.
- [x] Support `--exclude-path` for watched trees.
- [x] Support a configurable policy path through `--config`, falling back to the default user config path when present.
- [x] Deploy the release binary, local policy config, and selected audit or guard systemd service through `deploy.sh`; stop the enforcing service before replacing its protected policy, restore service availability if privileged installation fails, then restart into the selected mode.

## Verified deployment state

`verified: 2026-08-29`

- Deployment completed from behavior commit `7d652f6`; documentation follow-up is at `83c7a1e`.
- `target/release/config-guard` and installed `/home/osso/.cargo/bin/config-guard` match SHA-256 `77551fad838e6c6b9d229d6e822763aaab91e51c73796ef0c67a865d8e649037`.
- `config-guard.service` is active in guard mode with `MainPID=1160877`, `NRestarts=0`, and `Result=success`; `/run/config-guard/enforcing` is present.
- `./run-tests.sh` passed 173 tests at `7d652f6`; 18 privileged tests were ignored. The targeted privileged restart/refusal test passed 1 test, and the documentation test passed at `83c7a1e`.
- Post-deploy verification used automated refusal/restart coverage; no live UI cancellation was exercised.

## How it works

- [System design](../wiki/systems/config-guard.md)
- [Policy model](../wiki/systems/config-guard-policy.md)
- [Audit learning](../wiki/systems/config-guard-learning.md)
- [Reconcile workflow](../wiki/systems/config-guard-reconcile.md)

## Implementation inventory

- `src/main.rs` - CLI command parsing and command wiring for audit, audit-prompt, guard, reconcile, and prompt testing.
- `src/fanotify.rs` - mode-specific fanotify setup, mount/tree marking, scope filtering, overflow handling, and guard responses.
- `src/fanotify/guard.rs` - guard-mode event servicing, prompt coordination, and permission-event completion.
- `src/fanotify/audit.rs` - audit and audit-prompt open-identity capture, close-event classification, policy evaluation, learning, and logging orchestration.
- `src/fanotify/prompt_resolution.rs` - prompt decision caching, graphical-session detection, and prompt resolution.
- `src/fanotify/audit_identity.rs` - bounded PID/object-identity queues bridging audit open and close events across path renames.
- `src/fanotify/audit_process.rs` - bounded TTL cache of executable identities keyed by pidfd process generation for processes too short-lived for procfs inspection.
- `src/fanotify/event.rs` - fanotify metadata parsing, pidfd process-generation extraction, event target/object identity, and descriptor cleanup.
- `src/fanotify/watch.rs` - audit mount marks and guard tree-mark installation.
- `src/policy.rs` - policy config types, subject matching, ownership checks, sensitive-path checks, shared-path checks, and prompt decisions.
- `src/process.rs` - `/proc` process inspection, process subject extraction, command parsing, ancestor discovery, and Wayland/logind session plus display-only Pi context environment reads.
- `src/prompt.rs` - authd and command prompt adapters plus explicit, default, and transient answer provenance.
- `src/systemd_notify.rs` - systemd readiness notification transport and socket addressing.
- `src/learning.rs` - audit observation aggregation and learned TOML output for candidate owned paths.
- `src/reconcile.rs` - config-home inventory, association/archive planning, and apply-mode config/archive updates.
- `src/lib.rs` - public module exports for integration tests.
- `config/osso.toml` - local policy used by the deployed audit service.
- `config/config-guard.service` - default audit-mode systemd unit.
- `config/config-guard-guard.service` - explicit enforcement-mode systemd unit.
- `deploy.sh` - release build and explicit audit/guard install path for the binary, policy, and selected service file.
- `run-tests.sh` - project verification script.

## Tests asserting this spec

- `tests/policy.rs` - policy decisions, including exact `.gitignore` access precedence, strict non-owner denial precedence, and TOML parsing.
- `tests/root_integration/prompt_cache.rs` - privileged fanotify enforcement, including process-generation prompt caching, explicit Allow and Deny ancestry reuse until restart, stale queued-prompt suppression after process exit, strict non-owner denial without prompt fallback, and prompt-helper reads from watched unprotected files without deadlock.
- `tests/process_identity.rs` - process identity parsing contract.
- `tests/learning.rs` - audit learning root selection and alias mapping.
- `tests/reconcile.rs` - reconcile planning and apply behavior.
- `tests/config_file.rs` - local `config/osso.toml` policy expectations, including unowned Thunar config and WoW Sim state, unprotected Niri configuration and nanorc, and ancestry-scoped `sqlite3` and `systemd-executor` access to Firefox backup data.
- `tests/config_file/firefox.rs` - Firefox startup access to Firefox-owned crash-helper state.
- `tests/deployment.rs` - static audit-mode unit and deploy activation-script contract.
- `src/fanotify.rs` unit tests - mode masks, merged close classification, overflow handling, scope filtering, unknown-subject evaluation, directory walking, and excluded-tree behavior.
- `src/fanotify/tests/ancestry_authorization.rs` - explicit Allow and Deny ancestry reuse across helper generations and scopes, transient-deny non-reuse, and exact helper/owner executable key isolation.
- `src/prompt.rs` unit tests - authd confirmation-decline versus unavailable-response provenance and default behavior; Pi context detail line presence, absence, sanitization, length cap, and exclusion from authd environment.
- `src/fanotify/audit_identity.rs` unit tests - queued identities, bounded eviction, PID-generation replacement, take-on-close, and failed-open invalidation.
- `src/fanotify/audit_process.rs` unit tests - exec-identity TTL, capacity eviction, dynamic-loader handling, pidfs validation, and pidfd generation isolation.
- `src/systemd_notify.rs` unit tests - readiness message delivery over the systemd notification socket.
- `src/main.rs` unit tests - authd service timeout defaults for prompt-capable commands.
- `src/process.rs` unit tests - target Wayland/logind session and Pi context environment selection.

## Known gaps (current cycle)

- [ ] Add machine-checkable coverage for the CLI subcommand surface and default config-path behavior.
- [x] Complete audit burn-in, add durable observed workflow rules, and enable guard only through an explicit deployment choice.
- [ ] Add a policy review checklist for turning observed audit lines into durable allow rules, including the "no ad hoc cp allow" rule.

## Out of scope

- Kernel fanotify semantics beyond the event types Config Guard consumes.
- Prompt UI design beyond the request/decision contract exposed through `prompt.rs`.
- Persisting prompt decisions across Config Guard restarts.
- Full host policy for machines other than the local `osso` profile in `config/osso.toml`.
- Automatically switching from audit mode to guard mode; enforcement remains a deliberate post-burn-in decision.
- Race-free coverage of directories created after guard-mode startup; guard currently uses inode tree marks.
- Pre-write denial based on write-specific policy; `FAN_CLOSE_WRITE` reports writes only after they complete.
