//! Backend-agnostic CLI/orchestration logic shared by both mount-engine
//! binaries (`vault_mount.rs`/Dokan and `vault_mount_cbfs.rs`/CBFS
//! Connect): SafeConsole device registration, the `discover`/`register`/
//! `policy`/`status`/`info`/`password-reset`/`change-password`
//! subcommands, vault open-or-create + SafeConsole enrollment
//! resolution, and the background file-activity log-upload thread.
//!
//! None of this touches CBFS or Dokan APIs — it only calls into
//! `safeconsole::*`, `masterkey`, and `vault::Vault`, all backend-neutral
//! — so it lives here in the lib crate instead of being duplicated (or,
//! as it was until this module existed, only implemented once in the
//! CBFS binary and simply missing from the Dokan one).

use std::env;
use std::path::{Path, PathBuf};
use std::process::exit;

use crate::vault::Vault;


/// Turns a user-picked vault name into a valid Windows volume label:
/// strips characters NTFS/the shell reject in a label (`* ? / \ | . , ;
/// : + = [ ] < > "`), trims whitespace, and caps it at NTFS's 32-
/// character volume-label limit (FAT is stricter at 11, but every vault
/// mount here is backed by a real NTFS/exFAT host volume, not FAT, so 32
/// is the real ceiling). Falls back to "SafeCrypt Vault" if nothing
/// usable survives (an all-symbols name, or an empty one).
pub fn sanitize_volume_label(name: &str) -> String {
    const INVALID: &[char] = &['*', '?', '/', '\\', '|', '.', ',', ';', ':', '+', '=', '[', ']', '<', '>', '"'];
    let cleaned: String = name.chars().filter(|c| !INVALID.contains(c)).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "SafeCrypt Vault".to_string();
    }
    trimmed.chars().take(32).collect::<String>().trim().to_string()
}

/// Appends a timestamped line to the persistent engine log and echoes it
/// to stderr (so it still shows up when run interactively/with
/// `--stdin-passphrase` piping, same as the existing `eprintln!` calls
/// throughout these binaries). Best-effort — a log-write failure (e.g.
/// no disk space) never blocks a mount.
pub fn log_line(msg: &str) {
    // File half goes through tracing so it lands in the same log as
    // the debug!/info! calls elsewhere, with one level filter over all
    // of it (see logging.rs).
    tracing::info!("{msg}");

    // stderr half kept as-is on purpose: the MFC UI reads this
    // process's stderr and shows it verbatim when a mount fails, so
    // these are the lines a user actually sees in the error dialog.
    // tracing output deliberately does NOT go to stderr for the same
    // reason - see logging.rs.
    eprintln!("{msg}");
}

/// Verbose detail, only written when the UI's "Enable Debug Logs"
/// toggle is on (read from the registry at process start - see
/// logging.rs). File only; never stderr, so turning debug logging on
/// can't leak diagnostics into the UI's mount-failure dialog.
pub fn log_debug(msg: &str) {
    tracing::debug!("{msg}");
}

/// Everything a SafeConsole-enrolled new-vault creation needs after
/// [`safeconsole_enroll`] runs: enough to hash+create the vault
/// (`raw_password`) and, once that succeeds, to upload the recovery code
/// (`upload_recovery_code_if_supported`).
pub struct SafeConsoleEnrollment {
    pub connect_url: String,
    pub session_url: String,
    pub device_id: String,
    pub device_serial: String,
    pub cert_der: Vec<u8>,
    pub key_pem: String,
    pub mpwd_cert_id: Option<String>,
    pub raw_password: String,
    /// The server's own self-description, straight off the `/connect`
    /// discovery response (`node`/`version`/`licensee`/`plan`). Kept only
    /// so it can be mirrored into the registry alongside the vault — the
    /// MFC UI's Edit Vault dialog shows it as "Server: Online vX.Y.Z" and
    /// has no way to fetch it itself (a live GET on dialog open would
    /// block the UI thread on the network). Same "last known good"
    /// caching PortBlocker's tray does with its `serverVersion`.
    pub server_info: ServerDescription,
}

/// The displayable subset of `discovery::ConnectInfo` — everything the
/// Edit Vault dialog shows about the SafeConsole server this vault is
/// registered with.
#[derive(Debug, Clone, Default)]
pub struct ServerDescription {
    pub node: String,
    pub version: String,
    pub licensee: String,
    pub plan: String,
}

impl From<&crate::safeconsole::discovery::ConnectInfo> for ServerDescription {
    fn from(info: &crate::safeconsole::discovery::ConnectInfo) -> Self {
        Self {
            node: info.node.clone(),
            version: info.version.clone(),
            licensee: info.licensee.clone(),
            plan: info.plan.clone(),
        }
    }
}

impl SafeConsoleEnrollment {
    /// Uploads the recovery code (if the server's mpwd module is
    /// enabled), then records this vault in the shared cross-vault
    /// registry (`vault_registry`) — path, SafeConsole server, device ID,
    /// and the client request code needed later to redeem a password
    /// reset. This is the single choke point both `resolve_vault`'s
    /// create path and `cmd_register`'s one-shot `--vault`+
    /// `--stdin-password` path go through, so the registry always ends up
    /// consistent regardless of which command created the vault. Returns
    /// the client request code, if a recovery upload happened.
    pub fn upload_recovery_code_if_supported(&self, vault_path: &Path) -> Option<String> {
        // All progress messages here go to stderr, not stdout — this runs
        // inside cmd_register's --format=json one-shot path too, where any
        // stray stdout text besides the final JSON line breaks the
        // caller's parser (see the matching fix in Vault::create).
        let client_request_code = match &self.mpwd_cert_id {
            None => {
                eprintln!("SafeConsole password-recovery module isn't enabled for this device — skipping recovery code upload.");
                None
            }
            Some(cert_id) => {
                eprintln!("Uploading encrypted password-recovery code to SafeConsole...");
                match crate::safeconsole::recovery::upload_recovery_code(
                    &self.session_url,
                    &self.device_id,
                    &self.device_serial,
                    &self.cert_der,
                    &self.key_pem,
                    cert_id,
                    &self.raw_password,
                ) {
                    Ok(uploaded) => {
                        if let Err(e) = crate::safeconsole::recovery::save_recovery_blobs(vault_path, &uploaded) {
                            eprintln!("Warning: recovery code uploaded, but failed to save it locally: {e}");
                        }
                        eprintln!("Recovery code uploaded. Client Request Code: {}", uploaded.password_id);
                        Some(uploaded.password_id)
                    }
                    Err(e) => {
                        eprintln!("Warning: vault created, but the SafeConsole recovery code upload failed: {e}");
                        None
                    }
                }
            }
        };

        crate::safeconsole::vault_registry::upsert(
            &vault_path.display().to_string(),
            None,
            None,
            Some(&self.connect_url),
            Some(&self.device_id),
            client_request_code.as_deref(),
        );

        // Stamped separately from the upsert above because this is the
        // only moment we're known to have just talked to the server —
        // `server_checked` is what the UI renders as "Last Updated".
        crate::safeconsole::vault_registry::save_server_details(
            &vault_path.display().to_string(),
            &self.server_info.node,
            &self.server_info.version,
            &self.server_info.licensee,
            &self.server_info.plan,
        );

        client_request_code
    }
}

/// Steps 2–5 of the registration→vault-creation flow: discover the
/// server, register this device (or reuse an existing registration found
/// in `cert_store`), fetch the password policy, and get a
/// policy-compliant vault password — interactively (`stdin_password =
/// None`, the CLI path), or from a value the caller already collected
/// and validated itself (`Some(pw)`, the GUI path via
/// `--stdin-raw-password`; still re-validated here rather than trusted
/// blindly, since a stale/bypassed GUI check shouldn't be able to
/// smuggle a non-compliant password through). Exits the process on any
/// unrecoverable failure — there's no vault to fall back to yet.
pub fn safeconsole_enroll(
    // Which vault this registration belongs to — the identity it
    // produces is stored against this vault, not the machine.
    vault_path: &str,
    connect_url: &str,
    email: Option<String>,
    activation_code: Option<String>,
    stdin_password: Option<String>,
) -> SafeConsoleEnrollment {
    println!("Discovering SafeConsole server at {connect_url}...");
    let connect_info = crate::safeconsole::discovery::discover(connect_url).unwrap_or_else(|e| {
        eprintln!("SafeConsole discovery failed: {e}");
        exit(1);
    });
    println!(
        "  node={} licensee={} plan={} version={}",
        connect_info.node, connect_info.licensee, connect_info.plan, connect_info.version
    );

    let device_id = crate::safeconsole::cert_store::get_or_create_device_id(vault_path);

    let (key_pem, cert_der) = match crate::safeconsole::cert_store::load(vault_path) {
        Some(existing) => {
            println!("Reusing existing SafeConsole registration for device {device_id}.");
            existing
        }
        None => {
            let mut device = crate::safeconsole::device_info::DeviceInfo::new(device_id.clone());
            device.email = email;
            device.activation_code = activation_code;

            println!("Generating device keypair + CSR...");
            let csr = crate::safeconsole::csr::generate().unwrap_or_else(|e| {
                eprintln!("CSR generation failed: {e}");
                exit(1);
            });

            println!("Registering device {device_id} with SafeConsole...");
            let result = crate::safeconsole::registration::register(&connect_info, &device, &csr.csr_der)
                .unwrap_or_else(|e| {
                    eprintln!("SafeConsole registration failed: {e}");
                    exit(1);
                });

            crate::safeconsole::cert_store::save(vault_path, &csr.private_key_pem, &result.certificate_der)
                .unwrap_or_else(|e| {
                    eprintln!("Registered, but failed to save credentials locally: {e}");
                    exit(1);
                });
            println!("Registered.");
            (csr.private_key_pem, result.certificate_der)
        }
    };
    let _ = crate::safeconsole::cert_store::save_connect_url(vault_path, connect_url);

    let session_url = connect_info.session_url().to_string();

    println!("Fetching device status...");
    let status = crate::safeconsole::status::get_status(&session_url, &device_id, &cert_der, &key_pem)
        .unwrap_or_else(|e| {
            eprintln!("Failed to fetch device status: {e}");
            exit(1);
        });
    let device_serial = status["serial"].as_str().unwrap_or(&device_id).to_string();

    println!("Fetching password policy...");
    let config = crate::safeconsole::config::get_configuration(&session_url, &device_id, &cert_der, &key_pem)
        .unwrap_or_else(|e| {
            eprintln!("Failed to fetch device configuration: {e}");
            exit(1);
        });
    let policy = config.effective_password_policy();
    let mpwd_cert_id = config.mpwd.filter(|m| m.enabled).and_then(|m| m.certificate);

    if policy.enabled {
        println!(
            "  password policy: min length {}{}{}{}{}",
            policy.min_length,
            if policy.use_digit { ", digit required" } else { "" },
            if policy.use_uppercase { ", uppercase required" } else { "" },
            if policy.use_lowercase { ", lowercase required" } else { "" },
            if policy.use_special { ", special character required" } else { "" },
        );
    }

    let raw_password = match stdin_password {
        Some(pw) => {
            if let Some(violation) = policy.validate(&pw) {
                eprintln!("Password rejected: {violation}");
                exit(1);
            }
            pw
        }
        None => loop {
            let candidate = prompt_password_or_exit("Vault password: ", "--stdin-raw-password");
            match policy.validate(&candidate) {
                None => break candidate,
                Some(violation) => eprintln!("Password rejected: {violation}"),
            }
        },
    };

    SafeConsoleEnrollment {
        connect_url: connect_url.to_string(),
        session_url,
        device_id,
        device_serial,
        cert_der,
        key_pem,
        mpwd_cert_id,
        raw_password,
        server_info: ServerDescription::from(&connect_info),
    }
}

/// `discover --connection-token=<url> [--format=json]` — just the
/// discovery step, for a GUI wizard's first "connecting..." screen:
/// confirms the URL is a real SafeConsole server and shows
/// node/licensee/plan before committing to a full registration.
/// Read-only, no local state written.
pub fn cmd_discover(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let Some(connect_url) = args.iter().find_map(|a| a.strip_prefix("--connection-token=")) else {
        eprintln!("discover: --connection-token=<url> is required");
        exit(1);
    };

    match crate::safeconsole::discovery::discover(connect_url) {
        Ok(info) => {
            if json_format {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "node": info.node,
                        "licensee": info.licensee,
                        "plan": info.plan,
                        "version": info.version,
                        "additional_registration_parameters": info.additional_registration_parameters,
                    })
                );
            } else {
                println!(
                    "node={} licensee={} plan={} version={}",
                    info.node, info.licensee, info.plan, info.version
                );
            }
        }
        Err(e) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("discover: {e}");
            }
            exit(1);
        }
    }
}

/// `register --connection-token=<url> [--email=...] [--password=...] [--activation-code=...] [--format=json]`
/// — registers this machine with SafeConsole. See
/// `src/safeconsole/mod.rs` for the protocol writeup. If a device is
/// already registered locally, this re-registers (a fresh CSR/keypair)
/// rather than silently reusing it — call `info` first if the caller
/// wants to check that.
pub fn cmd_register(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let connection_token = args
        .iter()
        .find_map(|arg| arg.strip_prefix("--connection-token="))
        .map(str::to_string);
    let Some(connect_url) = connection_token else {
        eprintln!("register: --connection-token=<url> is required");
        exit(1);
    };
    let email = args.iter().find_map(|a| a.strip_prefix("--email=")).map(str::to_string);
    let password = args.iter().find_map(|a| a.strip_prefix("--password=")).map(str::to_string);
    let activation_code = args
        .iter()
        .find_map(|a| a.strip_prefix("--activation-code="))
        .map(str::to_string);
    // --vault=<path> + --stdin-password together select the one-shot flow:
    // register this device AND immediately create the vault there with the
    // password read from stdin AND upload its recovery code, all in this
    // one call. Leave both blank for the two-step flow — this call just
    // registers and hands back the policy, and a later `vault-mount`
    // invocation (once the caller has a policy-compliant password in hand)
    // does the actual vault creation + mount. Password comes from stdin
    // (never argv, unlike the pre-existing --password= form field below)
    // because this one really is the vault master password, not the
    // separate `device.password` registration-form field.
    let vault_path = args.iter().find_map(|a| a.strip_prefix("--vault=")).map(PathBuf::from);
    let stdin_password = args.iter().any(|a| a == "--stdin-password");

    macro_rules! fail {
        ($msg:expr) => {{
            let msg = $msg;
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("register: {msg}");
            }
            exit(1);
        }};
    }

    if stdin_password && vault_path.is_none() {
        fail!("--stdin-password requires --vault=<path> (one-shot register + create needs somewhere to create the vault)".to_string());
    }
    if let Some(vault_path) = &vault_path {
        if !stdin_password {
            fail!("--vault=<path> requires --stdin-password (one-shot register + create needs the vault password on stdin)".to_string());
        }
        // Read-only checks first — has_entry never touches the
        // filesystem, unlike ensure_local_files (which would materialize
        // files for an existing registry entry, then "discover" its own
        // just-written files here).
        if crate::safeconsole::vault_registry::has_entry(&vault_path.display().to_string()) || Vault::exists_at(vault_path) {
            fail!(format!("a vault already exists at {} — refusing to overwrite it", vault_path.display()));
        }
    }
    let new_vault_password = if stdin_password {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            fail!("failed to read password from stdin".to_string());
        }
        Some(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        None
    };

    if !json_format {
        println!("Discovering SafeConsole server at {connect_url}...");
    }
    let connect_info = match crate::safeconsole::discovery::discover(&connect_url) {
        Ok(info) => info,
        Err(e) => fail!(format!("discovery failed: {e}")),
    };
    if !json_format {
        println!(
            "  node={} licensee={} plan={} version={}",
            connect_info.node, connect_info.licensee, connect_info.plan, connect_info.version
        );
        if !connect_info.additional_registration_parameters.is_empty() {
            println!("  server also wants: {}", connect_info.additional_registration_parameters.join(", "));
        }
    }

    // The identity belongs to a vault. In the one-shot flow (--vault
    // given) it is stored against that vault. In the policy-fetch-only
    // flow there is no vault yet, so nothing is persisted — the vault's
    // own creation registers it properly later.
    let vault_key: Option<String> = vault_path.as_ref().map(|p| p.display().to_string());
    let device_id = match &vault_key {
        Some(key) => crate::safeconsole::cert_store::get_or_create_device_id(key),
        None => crate::safeconsole::cert_store::get_or_create_device_id_ephemeral(),
    };
    let mut device = crate::safeconsole::device_info::DeviceInfo::new(device_id.clone());
    device.email = email;
    device.password = password;
    device.activation_code = activation_code;

    if !json_format {
        println!("Generating device keypair + CSR...");
    }
    let csr = match crate::safeconsole::csr::generate() {
        Ok(csr) => csr,
        Err(e) => fail!(format!("CSR generation failed: {e}")),
    };

    if !json_format {
        println!("Registering device {device_id} with SafeConsole...");
    }
    match crate::safeconsole::registration::register(&connect_info, &device, &csr.csr_der) {
        Ok(result) => {
            if let Some(key) = &vault_key {
                if let Err(e) =
                    crate::safeconsole::cert_store::save(key, &csr.private_key_pem, &result.certificate_der)
                {
                    fail!(format!("registered, but failed to save credentials locally: {e}"));
                }
                let _ = crate::safeconsole::cert_store::save_connect_url(key, &connect_url);
            }

            // Fetch the password policy as part of registration itself —
            // whether or not this call also carried a --password (the
            // one-shot GUI flow: register + already have a password in
            // hand) or not (the two-step flow: register now, show the
            // policy, collect a compliant password on a later screen,
            // then the actual vault-mount call creates the vault). Either
            // way the caller gets the policy back from this one call
            // instead of needing a separate `policy` round-trip.
            let session_url = connect_info.session_url();
            let policy_result = crate::safeconsole::config::get_configuration(
                session_url,
                &device_id,
                &result.certificate_der,
                &csr.private_key_pem,
            );

            if !json_format {
                println!("Registered. Device credentials saved.");
            }

            match policy_result {
                Ok(config) => {
                    let policy = config.effective_password_policy();
                    let mpwd_cert_id = config.mpwd.as_ref().filter(|m| m.enabled).and_then(|m| m.certificate.clone());
                    let recovery_enabled = mpwd_cert_id.is_some();

                    // One-shot creation: --vault=<path> + --stdin-password
                    // were given, so create the vault right here (with its
                    // recovery code uploaded) instead of leaving that to a
                    // later `vault-mount` call.
                    let creation = match (&vault_path, &new_vault_password) {
                        (Some(vault_path), Some(raw_password)) => {
                            if let Some(violation) = policy.validate(raw_password) {
                                fail!(format!("password rejected: {violation}"));
                            }
                            let passphrase = crate::masterkey::hash_password(raw_password);
                            let vault = match Vault::create(vault_path, &passphrase) {
                                Ok(v) => v,
                                Err(e) => fail!(format!("vault creation failed: {e}")),
                            };
                            drop(vault);
                            log_line(&format!("register: created vault at {}", vault_path.display()));
                            let label = vault_path.file_name().and_then(|n| n.to_str());
                            crate::safeconsole::vault_registry::upsert(&vault_path.display().to_string(), label, None, None, None, None);
                            if let Err(e) = crate::safeconsole::server_info::save(vault_path, &connect_url, &device_id) {
                                eprintln!("Warning: vault created, but failed to save SafeConsole server info locally: {e}");
                            }

                            let device_serial = crate::safeconsole::status::get_status(
                                session_url,
                                &device_id,
                                &result.certificate_der,
                                &csr.private_key_pem,
                            )
                            .ok()
                            .and_then(|status| status["serial"].as_str().map(str::to_string))
                            .unwrap_or_else(|| device_id.clone());

                            let enrollment = SafeConsoleEnrollment {
                                connect_url: connect_url.clone(),
                                session_url: session_url.to_string(),
                                device_id: device_id.clone(),
                                device_serial,
                                cert_der: result.certificate_der.clone(),
                                key_pem: csr.private_key_pem.clone(),
                                mpwd_cert_id: mpwd_cert_id.clone(),
                                raw_password: raw_password.clone(),
                                server_info: ServerDescription::from(&connect_info),
                            };
                            let client_request_code = enrollment.upload_recovery_code_if_supported(vault_path);

                            // Registry mirror is complete now (upsert +
                            // upload_recovery_code_if_supported's own
                            // upsert both ran) — the local files were only
                            // needed to get through Vault::create above.
                            crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());

                            Some((vault_path.display().to_string(), client_request_code))
                        }
                        _ => None,
                    };

                    if json_format {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "device_id": device_id,
                                "node": connect_info.node,
                                "licensee": connect_info.licensee,
                                "plan": connect_info.plan,
                                "policy": {
                                    "enabled": policy.enabled,
                                    "min_length": policy.min_length,
                                    "use_digit": policy.use_digit,
                                    "use_uppercase": policy.use_uppercase,
                                    "use_lowercase": policy.use_lowercase,
                                    "use_special": policy.use_special,
                                },
                                "recovery_enabled": recovery_enabled,
                                "vault_created": creation.is_some(),
                                "vault": creation.as_ref().map(|(v, _)| v.clone()),
                                "client_request_code": creation.as_ref().and_then(|(_, c)| c.clone()),
                            })
                        );
                    } else {
                        if policy.enabled {
                            println!(
                                "Password policy: min length {}{}{}{}{}",
                                policy.min_length,
                                if policy.use_digit { ", digit required" } else { "" },
                                if policy.use_uppercase { ", uppercase required" } else { "" },
                                if policy.use_lowercase { ", lowercase required" } else { "" },
                                if policy.use_special { ", special character required" } else { "" },
                            );
                        }
                        if let Some((vault, code)) = &creation {
                            println!("Vault created at {vault}.");
                            if let Some(code) = code {
                                println!("Recovery code uploaded. Client Request Code: {code}");
                            }
                        }
                    }
                }
                Err(e) => {
                    if new_vault_password.is_some() {
                        // One-shot creation needs the policy to validate
                        // against — can't safely proceed without it.
                        fail!(format!("registered, but fetching the password policy (required for one-shot vault creation) failed: {e}"));
                    }
                    // Registration itself succeeded — a policy-fetch failure
                    // shouldn't fail the whole command otherwise, just report
                    // it (caller falls back to the server-side validation
                    // the actual vault-mount/create call still does).
                    if json_format {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "device_id": device_id,
                                "node": connect_info.node,
                                "licensee": connect_info.licensee,
                                "plan": connect_info.plan,
                                "policy": null,
                                "policy_error": e,
                            })
                        );
                    } else {
                        eprintln!("register: registered, but fetching the password policy failed: {e}");
                    }
                }
            }
        }
        Err(e) => fail!(e),
    }
}

/// `policy [--connection-token=<url>] --format=json` — fetches the
/// password policy (and whether the recovery-code module is enabled)
/// for the already-registered local device. `--connection-token` can be
/// omitted once this device has registered at least once — it falls
/// back to the server saved at that time.
pub fn cmd_policy(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let cli_vault = match resolve_cli_vault(&args) {
        Ok(v) => Some(v),
        Err(e) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("policy: {e}");
            }
            exit(1);
        }
    };
    let connect_url = args
        .iter()
        .find_map(|a| a.strip_prefix("--connection-token="))
        .map(str::to_string)
        .or_else(|| cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load_connect_url));

    macro_rules! fail {
        ($msg:expr) => {{
            let msg = $msg;
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("policy: {msg}");
            }
            exit(1);
        }};
    }

    let Some(connect_url) = connect_url else {
        fail!("no connection link given, and this device has no saved SafeConsole registration".to_string());
    };

    let Some((key_pem, cert_der)) = cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load) else {
        fail!("no registered device found locally - run `register` first".to_string());
    };
    let device_id = crate::safeconsole::cert_store::get_or_create_device_id(cli_vault.as_deref().unwrap_or_default());
    let connect_info = match crate::safeconsole::discovery::discover(&connect_url) {
        Ok(info) => info,
        Err(e) => fail!(format!("discovery failed: {e}")),
    };
    let session_url = connect_info.session_url();
    let config = match crate::safeconsole::config::get_configuration(session_url, &device_id, &cert_der, &key_pem) {
        Ok(c) => c,
        Err(e) => fail!(format!("configuration fetch failed: {e}")),
    };
    let policy = config.effective_password_policy();
    let recovery_enabled = config.mpwd.map(|m| m.enabled).unwrap_or(false);

    if json_format {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "policy": {
                    "enabled": policy.enabled,
                    "min_length": policy.min_length,
                    "use_digit": policy.use_digit,
                    "use_uppercase": policy.use_uppercase,
                    "use_lowercase": policy.use_lowercase,
                    "use_special": policy.use_special,
                },
                "recovery_enabled": recovery_enabled,
            })
        );
    } else {
        println!(
            "min_length={} digit={} uppercase={} lowercase={} special={} recovery_enabled={}",
            policy.min_length, policy.use_digit, policy.use_uppercase, policy.use_lowercase, policy.use_special, recovery_enabled
        );
    }
}

/// `status --connection-token=<url>` — an authenticated mTLS status GET
/// (`GET {rest_root}/devices/{id}`), presenting the certificate +
/// private key `register` saved earlier.
pub fn cmd_status(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let connection_token = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--connection-token="))
        .next()
        .map(str::to_string);
    let cli_vault = match resolve_cli_vault(&args) {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!("status: {e}");
            exit(1);
        }
    };
    let Some(connect_url) = connection_token else {
        eprintln!("status: --connection-token=<url> is required");
        exit(1);
    };

    let Some((key_pem, cert_der)) = cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load) else {
        eprintln!("status: no registered device found locally — run `register` first");
        exit(1);
    };
    let device_id = crate::safeconsole::cert_store::get_or_create_device_id(cli_vault.as_deref().unwrap_or_default());

    println!("Discovering SafeConsole server at {connect_url}...");
    let connect_info = match crate::safeconsole::discovery::discover(&connect_url) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("status: discovery failed: {e}");
            exit(1);
        }
    };

    println!("Requesting status for device {device_id} (mTLS client cert)...");
    match crate::safeconsole::status::get_status(connect_info.session_url(), &device_id, &cert_der, &key_pem) {
        Ok(json) => println!("{}", serde_json::to_string_pretty(&json).unwrap_or_default()),
        Err(e) => {
            eprintln!("status: {e}");
            exit(1);
        }
    }
}

/// `info --vault=<path> [--format=json] [value=client-request-code|connection-token]`
/// — read-only, offline (no network calls): reports the registered
/// device ID (if any) and this vault's Client Request Code (if a
/// recovery code has ever been uploaded for it).
pub fn cmd_info(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let vault_path = match resolve_cli_vault(&args) {
        Ok(v) => PathBuf::from(v),
        Err(e) => {
            eprintln!("info: {e}");
            exit(1);
        }
    };
    let cli_vault = Some(vault_path.display().to_string());
    let value_selector = args.iter().find_map(|a| a.strip_prefix("value="));
    let json_format = args.iter().any(|a| a == "--format=json");

    require_totp_or_exit("info", &args, json_format);

    ensure_local_files(&vault_path);
    let device_id = cli_vault
        .as_deref()
        .and_then(crate::safeconsole::cert_store::load)
        .map(|_| crate::safeconsole::cert_store::get_or_create_device_id(cli_vault.as_deref().unwrap_or_default()));
    let client_request_code = crate::safeconsole::recovery::load_recovery_blobs(&vault_path)
        .map(|(recovery_blob, _)| crate::safeconsole::recovery::password_id(&recovery_blob));
    let server_info = crate::safeconsole::server_info::load(&vault_path);
    let connect_url = server_info.as_ref().map(|s| s.connect_url.clone());

    if let Some(selector) = value_selector {
        match selector {
            "client-request-code" => match client_request_code {
                Some(code) => println!("{code}"),
                None => {
                    eprintln!("info: no recovery code on file for this vault");
                    exit(1);
                }
            },
            "connection-token" => match connect_url {
                Some(url) => println!("{url}"),
                None => {
                    eprintln!("info: no SafeConsole server info on file for this vault");
                    exit(1);
                }
            },
            other => {
                eprintln!("info: unknown value selector '{other}'");
                exit(1);
            }
        }
        crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());
        return;
    }

    let vault_exists = Vault::exists_at(&vault_path);
    if json_format {
        let json = serde_json::json!({
            "vault": vault_path.display().to_string(),
            "vault_exists": vault_exists,
            "device_id": device_id,
            "client_request_code": client_request_code,
            "connection_token": connect_url,
        });
        println!("{}", serde_json::to_string_pretty(&json).unwrap_or_default());
    } else {
        println!("Vault: {}", vault_path.display());
        println!("Vault exists: {vault_exists}");
        println!("Device ID: {}", device_id.as_deref().unwrap_or("(not registered)"));
        println!("Client Request Code: {}", client_request_code.as_deref().unwrap_or("(no recovery code on file)"));
        println!("SafeConsole server: {}", connect_url.as_deref().unwrap_or("(none on file)"));
    }
    crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());
}

/// `password-reset --vault=<path> --recovery-code=<code> [--new-password=<pw>|--stdin-new-password] [--connection-token=<url>] [--format=json]`
/// — redeems a response code from SafeConsole to recover the vault's
/// current password locally, then sets `--new-password`
/// (policy-validated when `--connection-token` is given).
pub fn cmd_password_reset(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let stdin_new_password = args.iter().any(|a| a == "--stdin-new-password");
    let vault_path = match resolve_cli_vault(&args) {
        Ok(v) => PathBuf::from(v),
        Err(e) => {
            eprintln!("password-reset: {e}");
            exit(1);
        }
    };
    let cli_vault = Some(vault_path.display().to_string());
    require_totp_or_exit("password-reset", &args, json_format);
    ensure_local_files(&vault_path);
    if !Vault::exists_at(&vault_path) {
        eprintln!("password-reset: no vault found at {}", vault_path.display());
        exit(1);
    }
    let connect_url = args
        .iter()
        .find_map(|a| a.strip_prefix("--connection-token="))
        .map(str::to_string)
        .or_else(|| cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load_connect_url));

    let Some((_, password_blob)) = crate::safeconsole::recovery::load_recovery_blobs(&vault_path) else {
        eprintln!("password-reset: no recovery code on file for this vault — nothing to redeem");
        exit(1);
    };

    let recovery_code = args
        .iter()
        .find_map(|a| a.strip_prefix("--recovery-code="))
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            print!("Recovery code from SafeConsole: ");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).expect("failed to read recovery code");
            line.trim().to_string()
        });

    let recovered_password = crate::safeconsole::recovery::redeem_response_code(&recovery_code, &password_blob)
        .unwrap_or_else(|e| {
            eprintln!("password-reset: {e}");
            exit(1);
        });
    let old_passphrase = crate::masterkey::hash_password(&recovered_password);

    let mut policy = crate::safeconsole::config::PasswordPolicy::disabled_default();
    let mut safeconsole_ctx: Option<(String, String, String, Vec<u8>, String, String)> = None;
    if let Some(connect_url) = &connect_url {
        let Some((key_pem, cert_der)) = cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load) else {
            eprintln!("password-reset: --connection-token given, but this device isn't registered with SafeConsole");
            exit(1);
        };
        let device_id = crate::safeconsole::cert_store::get_or_create_device_id(cli_vault.as_deref().unwrap_or_default());
        let connect_info = crate::safeconsole::discovery::discover(connect_url).unwrap_or_else(|e| {
            eprintln!("password-reset: SafeConsole discovery failed: {e}");
            exit(1);
        });
        let session_url = connect_info.session_url().to_string();

        let status = crate::safeconsole::status::get_status(&session_url, &device_id, &cert_der, &key_pem)
            .unwrap_or_else(|e| {
                eprintln!("password-reset: failed to fetch device status: {e}");
                exit(1);
            });
        let device_serial = status["serial"].as_str().unwrap_or(&device_id).to_string();

        let config = crate::safeconsole::config::get_configuration(&session_url, &device_id, &cert_der, &key_pem)
            .unwrap_or_else(|e| {
                eprintln!("password-reset: failed to fetch device configuration: {e}");
                exit(1);
            });
        policy = config.effective_password_policy();
        let mpwd_cert_id = config.mpwd.filter(|m| m.enabled).and_then(|m| m.certificate);

        if let Some(cert_id) = mpwd_cert_id {
            safeconsole_ctx = Some((session_url, device_id, device_serial, cert_der, key_pem, cert_id));
        }
    }

    let new_raw = if stdin_new_password {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).expect("failed to read new password from stdin");
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        if let Some(violation) = policy.validate(&pw) {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": format!("new password rejected: {violation}") }));
            } else {
                eprintln!("password-reset: new password rejected: {violation}");
            }
            exit(1);
        }
        pw
    } else {
        let arg_pw = args.iter().find_map(|a| a.strip_prefix("--new-password=")).map(str::to_string).filter(|s| !s.is_empty());
        match arg_pw {
            Some(pw) => {
                if let Some(violation) = policy.validate(&pw) {
                    eprintln!("password-reset: new password rejected: {violation}");
                    exit(1);
                }
                pw
            }
            None => loop {
                let candidate = prompt_password_or_exit("New vault password: ", "--stdin-passwords");
                match policy.validate(&candidate) {
                    None => break candidate,
                    Some(violation) => eprintln!("Password rejected: {violation}"),
                }
            },
        }
    };
    let new_passphrase = crate::masterkey::hash_password(&new_raw);

    if let Err(e) = Vault::change_password(&vault_path, &old_passphrase, &new_passphrase) {
        if json_format {
            println!("{}", serde_json::json!({ "ok": false, "error": format!("failed to set new password: {e}") }));
        } else {
            eprintln!("password-reset: failed to set new password: {e}");
        }
        exit(1);
    }
    if !json_format {
        println!("Vault password reset.");
    }

    let mut recovery_uploaded = false;
    let mut client_request_code: Option<String> = None;
    if let Some((session_url, device_id, device_serial, cert_der, key_pem, cert_id)) = safeconsole_ctx {
        if !json_format {
            println!("Uploading updated recovery code to SafeConsole...");
        }
        match crate::safeconsole::recovery::upload_recovery_code(&session_url, &device_id, &device_serial, &cert_der, &key_pem, &cert_id, &new_raw) {
            Ok(uploaded) => {
                if let Err(e) = crate::safeconsole::recovery::save_recovery_blobs(&vault_path, &uploaded) {
                    eprintln!("Warning: recovery code uploaded, but failed to save it locally: {e}");
                }
                recovery_uploaded = true;
                client_request_code = Some(uploaded.password_id.clone());
                if !json_format {
                    println!("Recovery code updated. Client Request Code: {}", uploaded.password_id);
                }
            }
            Err(e) => {
                if !json_format {
                    eprintln!("Warning: vault password reset, but the SafeConsole recovery code upload failed: {e}");
                }
            }
        }
    }

    // After both mk.scm (new wrap) and server.scm (possibly a fresh
    // mpwd_blob/mpwd_blob_passwd, above) have settled.
    crate::safeconsole::vault_registry::backup_files(&vault_path.display().to_string());
    crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());

    if json_format {
        println!(
            "{}",
            serde_json::json!({ "ok": true, "recovery_uploaded": recovery_uploaded, "client_request_code": client_request_code })
        );
    }
}

/// `change-password --vault=<path> [--connection-token=<url>]` —
/// confirms the vault's current password, prompts for a new one
/// (policy-validated when `--connection-token` is given and this device
/// is already registered), re-wraps the vault under it, and — when a
/// SafeConsole connection is available and the recovery module is
/// enabled — re-uploads the recovery code for the new password.
pub fn cmd_change_password(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let vault_path = match resolve_cli_vault(&args) {
        Ok(v) => PathBuf::from(v),
        Err(e) => {
            eprintln!("change-password: {e}");
            exit(1);
        }
    };
    let cli_vault = Some(vault_path.display().to_string());
    require_totp_or_exit("change-password", &args, false);
    ensure_local_files(&vault_path);
    if !Vault::exists_at(&vault_path) {
        eprintln!("change-password: no vault found at {}", vault_path.display());
        exit(1);
    }
    let connect_url = args.iter().find_map(|a| a.strip_prefix("--connection-token=")).map(str::to_string);

    // --stdin-passwords reads "current\nnew" from stdin instead of prompting.
    // rpassword needs a TTY, which a GUI does not have - without this the
    // only way to change a password is from a terminal.
    let stdin_passwords = args.iter().any(|a| a == "--stdin-passwords");

    let mut stdin_lines: Vec<String> = Vec::new();
    if stdin_passwords {
        let mut buf = String::new();
        use std::io::Read;
        if std::io::stdin().read_to_string(&mut buf).is_err() {
            eprintln!("change-password: could not read passwords from stdin");
            exit(1);
        }
        stdin_lines = buf.lines().map(|l| l.to_string()).collect();
        if stdin_lines.len() < 2 {
            eprintln!("change-password: --stdin-passwords needs two lines (current, then new)");
            exit(1);
        }
    }

    let old_raw = if stdin_passwords {
        stdin_lines[0].clone()
    } else {
        prompt_password_or_exit("Current vault password: ", "--stdin-passwords")
    };
    let old_passphrase = crate::masterkey::hash_password(&old_raw);

    // Open through the registry's key material when the vault's local key
    // files have been purged - which is the normal state for a
    // registry-backed vault, not an edge case. Opening the folder directly
    // reports "current password is incorrect" for a perfectly good password,
    // because what is actually missing is mk.scm.
    let path_key = vault_path.display().to_string();
    let registry_key_material = crate::safeconsole::vault_registry::key_material(&path_key);

    let opened = match &registry_key_material {
        Some(km) => Vault::open_with(&vault_path, km, &old_passphrase),
        None => Vault::open(&vault_path, &old_passphrase),
    };
    if let Err(e) = opened {
        eprintln!("change-password: current password is incorrect ({e})");
        exit(1);
    }

    let mut policy = crate::safeconsole::config::PasswordPolicy::disabled_default();
    let mut safeconsole_ctx: Option<(String, String, String, Vec<u8>, String, String)> = None;
    if let Some(connect_url) = &connect_url {
        let Some((key_pem, cert_der)) = cli_vault.as_deref().and_then(crate::safeconsole::cert_store::load) else {
            eprintln!("change-password: --connection-token given, but this device isn't registered with SafeConsole yet — run `register` first, or omit --connection-token for a local-only change");
            exit(1);
        };
        let device_id = crate::safeconsole::cert_store::get_or_create_device_id(cli_vault.as_deref().unwrap_or_default());
        let connect_info = crate::safeconsole::discovery::discover(connect_url).unwrap_or_else(|e| {
            eprintln!("change-password: SafeConsole discovery failed: {e}");
            exit(1);
        });
        let session_url = connect_info.session_url().to_string();

        let status = crate::safeconsole::status::get_status(&session_url, &device_id, &cert_der, &key_pem)
            .unwrap_or_else(|e| {
                eprintln!("change-password: failed to fetch device status: {e}");
                exit(1);
            });
        let device_serial = status["serial"].as_str().unwrap_or(&device_id).to_string();

        let config = crate::safeconsole::config::get_configuration(&session_url, &device_id, &cert_der, &key_pem)
            .unwrap_or_else(|e| {
                eprintln!("change-password: failed to fetch device configuration: {e}");
                exit(1);
            });
        policy = config.effective_password_policy();
        let mpwd_cert_id = config.mpwd.filter(|m| m.enabled).and_then(|m| m.certificate);

        if let Some(cert_id) = mpwd_cert_id {
            safeconsole_ctx = Some((session_url, device_id, device_serial, cert_der, key_pem, cert_id));
        } else {
            println!("SafeConsole password-recovery module isn't enabled for this device — the new password won't be uploaded.");
        }
    }

    let new_raw = loop {
        // From stdin there is no second chance to retype, so a rejected
        // password is a hard failure rather than a re-prompt loop.
        let candidate = if stdin_passwords {
            stdin_lines[1].clone()
        } else {
            prompt_password_or_exit("New vault password: ", "--stdin-passwords")
        };
        if stdin_passwords {
            if candidate == old_raw {
                eprintln!("New password must be different from the current password.");
                exit(1);
            }
            if let Some(violation) = policy.validate(&candidate) {
                eprintln!("Password rejected: {violation}");
                exit(1);
            }
            break candidate;
        }
        if candidate == old_raw {
            eprintln!("New password must be different from the current password.");
            continue;
        }
        match policy.validate(&candidate) {
            None => break candidate,
            Some(violation) => eprintln!("Password rejected: {violation}"),
        }
    };
    let new_passphrase = crate::masterkey::hash_password(&new_raw);

    if let Err(e) = Vault::change_password(&vault_path, &old_passphrase, &new_passphrase) {
        eprintln!("change-password: failed to change password: {e}");
        exit(1);
    }
    println!("Vault password changed.");

    if let Some((session_url, device_id, device_serial, cert_der, key_pem, cert_id)) = safeconsole_ctx {
        println!("Uploading updated recovery code to SafeConsole...");
        match crate::safeconsole::recovery::upload_recovery_code(&session_url, &device_id, &device_serial, &cert_der, &key_pem, &cert_id, &new_raw) {
            Ok(uploaded) => {
                if let Err(e) = crate::safeconsole::recovery::save_recovery_blobs(&vault_path, &uploaded) {
                    eprintln!("Warning: recovery code uploaded, but failed to save it locally: {e}");
                }
                println!("Recovery code updated. Client Request Code: {}", uploaded.password_id);
            }
            Err(e) => eprintln!("Warning: vault password changed, but the SafeConsole recovery code upload failed: {e}"),
        }
    }

    // After both mk.scm (new wrap) and server.scm (possibly a fresh
    // mpwd_blob/mpwd_blob_passwd, above) have settled — mirroring before
    // the recovery upload would leave the registry copy holding the
    // password-reset recovery blob.
    crate::safeconsole::vault_registry::backup_files(&vault_path.display().to_string());
    crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());
}

/// `list [--format=json]` — enumerates every vault this machine's
/// SafeCrypt.exe knows about (from the shared `vault_registry`, entirely
/// independent of any UI's own bookkeeping): path, label, last mount
/// point, SafeConsole server, device ID, client request code. This is
/// what makes the CLI fully standalone — a caller (UI or otherwise) never
/// has to maintain its own duplicate list, it can just ask.
pub fn cmd_list(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let entries = crate::safeconsole::vault_registry::list();
    if json_format {
        println!("{}", serde_json::json!({ "ok": true, "vaults": entries }));
    } else if entries.is_empty() {
        println!("No known vaults.");
    } else {
        for e in &entries {
            println!(
                "{} {} label={} mount={} server={}",
                e.serial,
                e.path,
                e.label.as_deref().unwrap_or("(none)"),
                e.last_mount_point.as_deref().unwrap_or("(never mounted)"),
                e.connect_url.as_deref().unwrap_or("(local, no SafeConsole)"),
            );
        }
    }
}

/// `remove --vault=<path> [--format=json]` — forgets a vault (removes its
/// entry from `vault_registry`), without touching anything on disk. For
/// "delete this vault entirely" the caller still needs to separately
/// remove the vault's directory — this is purely bookkeeping, matching
/// the MFC UI's existing "Remove Drive" (which never deleted vault files
/// either, just the list entry).
pub fn cmd_remove(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let vault_path = args.iter().find_map(|a| a.strip_prefix("--vault=")).map(PathBuf::from);
    let Some(vault_path) = vault_path else {
        eprintln!("remove: --vault=<path> is required");
        exit(1);
    };
    crate::safeconsole::vault_registry::remove(&vault_path.display().to_string());
    if json_format {
        println!("{}", serde_json::json!({ "ok": true }));
    } else {
        println!("Removed {} from the vault list.", vault_path.display());
    }
}

/// `backup --vault=<path> --output=<file> [--stdin-password]` — builds a
/// portable, password-protected backup archive of this vault's
/// registry-mirrored key/config material (`mk.scm`/`server.scm`/
/// `vault.scm` — see `vault_registry::create_backup_archive`). Unlike
/// the registry mirror itself (DPAPI, tied to this Windows login), the
/// archive is encrypted with only the password — restorable on any
/// machine with any SafeCrypt.exe install.
pub fn cmd_backup(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let vault_path = args.iter().find_map(|a| a.strip_prefix("--vault=")).map(PathBuf::from);
    let Some(vault_path) = vault_path else {
        eprintln!("backup: --vault=<path> is required");
        exit(1);
    };
    let output_path = args.iter().find_map(|a| a.strip_prefix("--output=")).map(PathBuf::from);
    let Some(output_path) = output_path else {
        eprintln!("backup: --output=<file> is required");
        exit(1);
    };

    // Before --stdin-password below, if --stdin-totp-code is also used —
    // stdin lines are consumed in this order, so the caller must pipe
    // the TOTP code first, then the archive password.
    require_totp_or_exit("backup", &args, json_format);

    let password = if args.iter().any(|a| a == "--stdin-password") {
        read_stdin_line("backup", "backup password")
    } else {
        let first = prompt_password_or_exit("Backup archive password: ", "--stdin-password");
        let confirm = prompt_password_or_exit("Confirm backup archive password: ", "--stdin-password");
        if first != confirm {
            eprintln!("backup: passwords didn't match");
            exit(1);
        }
        first
    };

    match crate::safeconsole::vault_registry::create_backup_archive(&vault_path.display().to_string(), &output_path, &password) {
        Ok(()) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": true, "output": output_path.display().to_string() }));
            } else {
                println!("Backup written to {}", output_path.display());
            }
        }
        Err(e) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("backup: {e}");
            }
            exit(1);
        }
    }
}

/// `restore --input=<file> --output=<vault dir> [--stdin-password]` —
/// reverses `backup`: decrypts the archive and writes `mk.scm`/
/// `server.scm`/`vault.scm` into `--output`. Doesn't touch the registry
/// or mount anything — a normal `register`/mount of the restored folder
/// repopulates the registry mirror from there.
pub fn cmd_restore(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");
    let input_path = args.iter().find_map(|a| a.strip_prefix("--input=")).map(PathBuf::from);
    let Some(input_path) = input_path else {
        eprintln!("restore: --input=<file> is required");
        exit(1);
    };
    let output_path = args.iter().find_map(|a| a.strip_prefix("--output=")).map(PathBuf::from);
    let Some(output_path) = output_path else {
        eprintln!("restore: --output=<vault dir> is required");
        exit(1);
    };

    require_totp_or_exit("restore", &args, json_format);

    let password = if args.iter().any(|a| a == "--stdin-password") {
        read_stdin_line("restore", "backup password")
    } else {
        prompt_password_or_exit("Backup archive password: ", "--stdin-password")
    };

    match crate::safeconsole::vault_registry::restore_backup_archive(&input_path, &password, &output_path) {
        Ok(()) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": true, "output": output_path.display().to_string() }));
            } else {
                println!("Restored mk.scm/server.scm/vault.scm to {}", output_path.display());
            }
        }
        Err(e) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("restore: {e}");
            }
            exit(1);
        }
    }
}

/// `qr-code --data=<string> [--output=<file.png>] [--format=json]` —
/// renders `data` (the caller builds the full `otpauth://totp/...` URL —
/// this subcommand just encodes whatever string it's given) as a QR code
/// PNG entirely offline. Replaces the old MFC UI's approach of loading
/// the code from `chart.googleapis.com` in an embedded browser control —
/// dead since Google shut that API down, and a bad idea even when it
/// worked, since it meant sending the TOTP secret out over the network
/// just to render an image.
///
/// With `--format=json`, the PNG comes back as `png_base64` in the
/// response — the caller (the MFC UI) decodes and displays it directly,
/// no temp file needed for the common case. `--output=<file>` is still
/// available (and included alongside `png_base64` if both are given) for
/// callers that do want a file on disk.
pub fn cmd_qrcode(args: std::slice::Iter<'_, String>) {
    let args: Vec<String> = args.cloned().collect();
    let json_format = args.iter().any(|a| a == "--format=json");

    let data = args.iter().find_map(|a| a.strip_prefix("--data="));
    let Some(data) = data else {
        eprintln!("qr-code: --data=<string> is required");
        exit(1);
    };

    let output_path = args.iter().find_map(|a| a.strip_prefix("--output=")).map(PathBuf::from);

    let png = match qr_to_png_bytes(data) {
        Ok(png) => png,
        Err(e) => {
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("qr-code: {e}");
            }
            exit(1);
        }
    };

    if let Some(path) = &output_path {
        if let Err(e) = std::fs::write(path, &png) {
            let msg = format!("write {}: {e}", path.display());
            if json_format {
                println!("{}", serde_json::json!({ "ok": false, "error": msg }));
            } else {
                eprintln!("qr-code: {msg}");
            }
            exit(1);
        }
    }

    if json_format {
        use base64::Engine;
        let png_base64 = base64::engine::general_purpose::STANDARD.encode(&png);
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "png_base64": png_base64,
                "output": output_path.map(|p| p.display().to_string()),
            })
        );
    } else if let Some(path) = output_path {
        println!("QR code written to {}", path.display());
    } else {
        eprintln!("qr-code: no --output given; pass --format=json to get the PNG back as base64 instead");
        exit(1);
    }
}

/// Encodes `data` as a QR code and returns raw PNG bytes. The QR matrix
/// itself comes from the `qrcode` crate — encoding one correctly (error
/// correction, masking, format/version info) isn't something to
/// hand-roll — but the PNG/zlib/deflate framing around it is written
/// directly here instead of pulling in the `image`/`png` crates: their
/// larger dependency graph was enough to shift Cargo's build-script
/// fingerprint for the unrelated aws-lc-fips-sys crate and force a
/// from-scratch rebuild, which needs a Go toolchain this machine doesn't
/// have. Deflate blocks are written "stored" (uncompressed) — plenty
/// small for a QR bitmap, no compressor needed.
fn qr_to_png_bytes(data: &str) -> Result<Vec<u8>, String> {
    let code = qrcode::QrCode::new(data.as_bytes()).map_err(|e| format!("encode QR: {e}"))?;
    let modules = code.width();
    let colors = code.to_colors();

    const MARGIN: usize = 4; // quiet zone, in modules — QR spec recommends >= 4
    const SCALE: usize = 8;  // pixels per module
    let total_modules = modules + MARGIN * 2;
    let size = total_modules * SCALE;

    let mut pixels = vec![255u8; size * size];
    for y in 0..modules {
        for x in 0..modules {
            if colors[y * modules + x] == qrcode::Color::Dark {
                let px0 = (x + MARGIN) * SCALE;
                let py0 = (y + MARGIN) * SCALE;
                for py in py0..py0 + SCALE {
                    let row_start = py * size + px0;
                    for p in &mut pixels[row_start..row_start + SCALE] {
                        *p = 0;
                    }
                }
            }
        }
    }

    Ok(encode_grayscale_png(&pixels, size, size))
}

fn encode_grayscale_png(pixels: &[u8], width: usize, height: usize) -> Vec<u8> {
    let mut raw = Vec::with_capacity(height * (width + 1));
    for row in pixels.chunks(width) {
        raw.push(0); // filter type: None
        raw.extend_from_slice(row);
    }

    let zlib_data = zlib_store(&raw);

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(0); // color type: grayscale
    ihdr.push(0); // compression method
    ihdr.push(0); // filter method
    ihdr.push(0); // interlace method
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib_data);
    write_png_chunk(&mut png, b"IEND", &[]);

    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);

    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

// zlib wrapper around deflate "stored" (uncompressed) blocks.
fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x78); // CMF: deflate, 32K window
    out.push(0x01); // FLG: no preset dict, fastest level (valid check bits for 0x78)

    let mut i = 0;
    loop {
        let remaining = data.len() - i;
        let block_len = remaining.min(65535);
        let is_final = i + block_len == data.len();
        out.push(if is_final { 1 } else { 0 });
        out.extend_from_slice(&(block_len as u16).to_le_bytes());
        out.extend_from_slice(&(!(block_len as u16)).to_le_bytes());
        out.extend_from_slice(&data[i..i + block_len]);
        i += block_len;
        if is_final {
            break;
        }
    }

    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

// Bit-by-bit CRC-32 (zlib/PNG polynomial) — no precomputed table since
// this only ever runs over a handful of small PNG chunks.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Checks `env::args()` for one of the subcommands implemented in this
/// module (`register`/`status`/`discover`/`policy`/`change-password`/
/// `info`/`password-reset`/`list`/`remove`/`backup`/`restore`/`qr-code`)
/// and runs it if found. Returns `true` if a subcommand was dispatched
/// (the caller's `main()` should return immediately in that case) —
/// `false` means the caller should fall through to its own
/// backend-specific mount flow.
pub fn dispatch_common_subcommand() -> bool {
    let raw_args: Vec<String> = env::args().collect();
    let sub = raw_args.get(1).map(String::as_str);
    match sub {
        Some("register") => cmd_register(raw_args[2..].iter()),
        Some("status") => cmd_status(raw_args[2..].iter()),
        Some("discover") => cmd_discover(raw_args[2..].iter()),
        Some("policy") => cmd_policy(raw_args[2..].iter()),
        Some("change-password") => cmd_change_password(raw_args[2..].iter()),
        Some("info") => cmd_info(raw_args[2..].iter()),
        Some("password-reset") => cmd_password_reset(raw_args[2..].iter()),
        Some("doctor") => cmd_doctor(raw_args[2..].iter()),
        Some("list") => cmd_list(raw_args[2..].iter()),
        Some("remove") => cmd_remove(raw_args[2..].iter()),
        Some("backup") => cmd_backup(raw_args[2..].iter()),
        Some("restore") => cmd_restore(raw_args[2..].iter()),
        Some("qr-code") => cmd_qrcode(raw_args[2..].iter()),
        _ => return false,
    }
    true
}

/// `doctor [--fix]` — diagnoses the Dokan mount prerequisites on this
/// machine: `dokan2.dll` next to this exe, `dokan2.sys`/`dokan2.cat` in
/// `System32\drivers`, and the `Dokan2` service itself. Modeled on
/// PortBlocker's own `doctor` command, including its report-only-by-
/// default/`--fix`-to-repair convention — a single thing to run and
/// paste the output of when a mount silently fails, instead of walking
/// through `sc query`/file-existence checks by hand over SSH/RDP every
/// time (as this project has had to do repeatedly while bringing the
/// Dokan backend up). Repair steps that need admin rights (installing
/// the service, writing to System32\drivers) are skipped with a clear
/// message if this process isn't elevated — `doctor` doesn't attempt to
/// self-elevate.
/// Asks for a password on the terminal, or explains why it cannot.
///
/// rpassword needs a terminal. Spawned by a GUI, run from a script, or piped,
/// there is no terminal to read from and it fails - which used to arrive as a
/// panic and a Rust backtrace ("failed to read password: Device not
/// configured"), which tells the user nothing about what to do instead.
///
/// Every command that prompts also accepts the password on stdin, so the
/// message names that flag rather than only reporting the failure.
fn prompt_password_or_exit(prompt: &str, stdin_flag: &str) -> String {
    match rpassword::prompt_password(prompt) {
        Ok(value) => value,
        Err(e) => {
            eprintln!(
                "SafeCrypt: cannot ask for a password here ({e}). \
                 There is no terminal to read from - pass it on stdin with {stdin_flag} instead."
            );
            exit(2);
        }
    }
}

pub fn cmd_doctor(args: std::slice::Iter<'_, String>) {
    let fix = args.map(String::as_str).any(|a| a == "--fix");

    println!("SafeCrypt Doctor");
    println!("================\n");

    // --fix exists for Windows, where the repairable faults are a missing
    // dokan2.sys and a stopped Dokan2 service - things an installer put there
    // and an installer can put back. macOS mounts through the NFS client the
    // system already ships, so nothing here has an automatic remedy, and
    // offering one would be inviting the user to press a button that does
    // nothing. Report only, and say so if --fix is passed rather than
    // accepting it silently.
    let repairable = cfg!(windows);
    let elevated = if repairable { is_elevated() } else { false };

    if repairable {
        if fix {
            println!(
                "Running elevated: {}",
                if elevated { "yes" } else { "no — re-run with more privilege to apply fixes below" }
            );
        } else {
            println!("Mode: report only (pass --fix to repair automatically)");
        }
        println!();
    } else if fix {
        println!("Note: --fix has nothing to repair on macOS — this is a report.\n");
    }

    let exe_dir = env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let Some(exe_dir) = exe_dir else {
        println!("[FAIL] couldn't determine this binary's own directory — can't run further checks.");
        return;
    };

    let issues = platform_doctor::run(&exe_dir, fix, elevated);

    println!();
    if issues == 0 {
        println!("All checks passed — mounting should work.");
    } else if !repairable {
        // Each check prints its own remedy, which is the only guidance there
        // is here.
        println!("{issues} issue(s) found — see the note on each line above.");
    } else if fix {
        println!("{issues} issue(s) found. If any weren't fixed above, re-run \"doctor --fix\" with more privilege.");
    } else {
        println!("{issues} issue(s) found. Re-run \"doctor --fix\" to repair what can be repaired.");
    }
    log_line(&format!("doctor: ran with {issues} issue(s) found (fix={fix}, elevated={elevated})"));
}

/// The checks worth running differ completely by platform, so each one brings
/// its own. Reporting on dokan2.sys and C:\\Windows from a Mac was not a
/// cosmetic problem: doctor exists to tell someone why mounting is broken, and
/// it was answering with four failures that have nothing to do with this
/// machine while saying nothing about anything that could actually be wrong.
#[cfg(windows)]
mod platform_doctor {
    use super::*;

    pub fn run(exe_dir: &Path, fix: bool, elevated: bool) -> u32 {
        windows_checks(exe_dir, fix, elevated)
    }
}

#[cfg(not(windows))]
mod platform_doctor {
    use super::*;

    pub fn run(_exe_dir: &Path, _fix: bool, _elevated: bool) -> u32 {
        macos_checks(_exe_dir)
    }
}


/// The classic `net session` trick — succeeds only when the calling
/// process holds an elevated (admin) token. No new dependency needed for
/// a one-shot diagnostic check.

#[cfg(windows)]
fn windows_checks(exe_dir: &Path, fix: bool, elevated: bool) -> u32 {
    let drivers_dir = exe_dir.join("drivers");
    let mut issues = 0u32;

    // dokan2.dll lives in drivers\ alongside the other third-party
    // binaries — the installer deliberately keeps the install root to
    // just this app's own two exes. The UI puts drivers\ on PATH before
    // spawning this exe (SkyCryptor's EnsureDriversOnPath), which is how
    // the loader resolves it; a copy next to the exe would also work but
    // isn't the shipped layout, so don't create one here. Accept either
    // location, and report the drivers\ one as the expected home.
    let dll_drivers = drivers_dir.join("dokan2.dll");
    let dll_root = exe_dir.join("dokan2.dll");
    if dll_drivers.exists() {
        println!("[OK]      dokan2.dll present at {}", dll_drivers.display());
    } else if dll_root.exists() {
        println!("[OK]      dokan2.dll present at {}", dll_root.display());
    } else {
        issues += 1;
        println!("[MISSING] dokan2.dll not found in {} (or next to this exe) — reinstall SafeCrypt to restore it", drivers_dir.display());
    }

    // dokan2.sys/dokan2.cat in System32\drivers — the fixed path
    // dokanctl.exe (and the kernel) expect the driver at. The MSI also
    // places these, so this is a repair path for an install where they
    // were removed (AV quarantine, manual cleanup) rather than the
    // normal way they arrive.
    let sys_dir = PathBuf::from(env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()))
        .join("System32")
        .join("drivers");
    for name in ["dokan2.sys", "dokan2.cat"] {
        let dest = sys_dir.join(name);
        if dest.exists() {
            println!("[OK]      {name} present at {}", dest.display());
            continue;
        }
        issues += 1;
        if !fix {
            println!("[MISSING] {name} not found at {}", dest.display());
            continue;
        }
        if !elevated {
            println!("[FAIL]    {name} missing at {} — re-run as Administrator to fix", dest.display());
            continue;
        }
        let src = drivers_dir.join(name);
        if src.exists() {
            match std::fs::copy(&src, &dest) {
                Ok(_) => println!("[FIXED]   copied {name} to {}", dest.display()),
                Err(e) => println!("[FAIL]    {name} missing at {} — couldn't copy: {e}", dest.display()),
            }
        } else {
            println!("[FAIL]    {name} missing at {} — no source copy bundled in {}", dest.display(), drivers_dir.display());
        }
    }

    // The Dokan2 service itself.
    if dokan2_service_running() {
        println!("[OK]      Dokan2 service is installed and running");
    } else {
        issues += 1;
        if !fix {
            println!("[MISSING] Dokan2 service is not running");
        } else if !elevated {
            println!("[FAIL]    Dokan2 service is not running — re-run as Administrator to fix");
        } else {
            let dokanctl = drivers_dir.join("dokanctl.exe");
            if dokanctl.exists() {
                println!("[FIX]     Dokan2 service is not running — reinstalling (this can take up to a minute)...");
                match repair_dokan_service(&dokanctl) {
                    Ok(()) => println!("[FIXED]   Dokan2 service is now installed and running"),
                    Err(e) => println!("[FAIL]    couldn't get Dokan2 service running: {e}"),
                }
            } else {
                println!("[FAIL]    dokanctl.exe not found at {} — can't reinstall the service", dokanctl.display());
            }
        }
    }

    issues
}

/// What can actually stop a mount on macOS: the pieces the engine needs, the
/// NFS client it drives, the store its keys live in, and mounts left behind by
/// something that exited badly.
#[cfg(not(windows))]
fn macos_checks(exe_dir: &Path) -> u32 {
    let mut issues = 0u32;

    // aws-lc's FIPS build ships as a dylib beside the binary. Missing, the
    // engine does not start at all, which surfaces as a mount that fails
    // instantly with nothing in the log to say why.
    let dylib = std::fs::read_dir(exe_dir).ok().and_then(|entries| {
        entries
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|name| name.starts_with("libaws_lc_fips") && name.ends_with(".dylib"))
    });
    match dylib {
        Some(name) => println!("[OK]      crypto library present ({name})"),
        None => {
            issues += 1;
            println!(
                "[MISSING] libaws_lc_fips*.dylib not found in {} — reinstall SafeCrypt",
                exe_dir.display()
            );
        }
    }

    // The mount is performed by the system NFS client, which is why this needs
    // no kernel extension and no administrator rights.
    if Path::new("/sbin/mount_nfs").exists() {
        println!("[OK]      NFS client present (/sbin/mount_nfs)");
    } else {
        issues += 1;
        println!("[FAIL]    /sbin/mount_nfs is missing — this macOS install cannot mount NFS");
    }

    // The vault registry: paths, labels, and the wrapped key material.
    match env::var("HOME") {
        Ok(home) => {
            let store = Path::new(&home)
                .join("Library/Application Support/DataLocker/SafeCrypt/vaults.plist");
            if store.exists() {
                println!("[OK]      vault registry at {}", store.display());
            } else {
                println!(
                    "[INFO]    no vault registry yet at {} — written with the first vault",
                    store.display()
                );
            }
        }
        Err(_) => {
            issues += 1;
            println!("[FAIL]    HOME is not set — cannot locate the vault registry");
        }
    }

    // Everything secret is wrapped with this one key. Without it, a vault whose
    // on-disk key files have been purged cannot be opened at all.
    // Asked, never created. doctor reports; it does not change the machine it
    // is reporting on - and the creating version of this call hung for nearly
    // two hours on a headless runner waiting for a keychain dialog.
    use crate::safeconsole::keychain::ProfileKeyState;
    match crate::safeconsole::keychain::profile_key_state() {
        ProfileKeyState::Present => {
            println!("[OK]      profile key present in the keychain");
        }
        ProfileKeyState::Absent => {
            // Not a fault. A machine with no vaults has no key yet, and the
            // first vault writes one.
            println!("[INFO]    no profile key yet — written with the first vault");
        }
        ProfileKeyState::Unreachable => {
            issues += 1;
            println!("[FAIL]    the keychain could not be read — vault key material cannot be unwrapped");
            println!("          an ad-hoc build cannot reach the data-protection keychain; use a signed build");
        }
    }

    // A vault the registry calls mounted that is not mounted means an engine
    // died without clearing up, and the UI will offer to open something that is
    // no longer there.
    let mounted = std::process::Command::new("/sbin/mount")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut stale = 0u32;
    for entry in crate::safeconsole::vault_registry::list() {
        if !entry.mounted {
            continue;
        }
        let point = entry.last_mount_point.clone().unwrap_or_default();
        if point.is_empty() || !mounted.contains(&format!(" on {point} ")) {
            stale += 1;
            println!("[WARN]    {} is recorded as mounted but is not", entry.path);
        }
    }
    if stale == 0 {
        println!("[OK]      no stale mount records");
    } else {
        issues += stale;
    }

    issues
}

fn is_elevated() -> bool {
    std::process::Command::new("net")
        .args(["session"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Whether `sc query Dokan2` reports the service as actually running
/// (not just installed — a stuck/STOP_PENDING service should still be
/// treated as broken here).
fn dokan2_service_running() -> bool {
    std::process::Command::new("sc")
        .args(["query", "Dokan2"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

/// Removes then reinstalls the Dokan2 service, polling for the SCM to
/// actually finish removing the old one before reinstalling.
///
/// The polling isn't belt-and-braces: `dokanctl /i d` fails outright if a
/// Dokan2 service already exists, and after `/r d` the SCM keeps the
/// service in MARKED_FOR_DELETE (error 1072) for a while — long enough
/// that a fixed 10-attempt/750ms retry loop was observed failing every
/// single attempt while the service did clear shortly afterwards. So wait
/// for it to genuinely disappear, then install once, with a few retries
/// only as a backstop. This is what the MSI's driver-install step runs
/// (via `doctor --fix`); it used to shell out to an
/// `install_dokan_driver.ps1` doing exactly this, which is no longer
/// shipped.
fn repair_dokan_service(dokanctl: &Path) -> Result<(), String> {
    let _ = std::process::Command::new(dokanctl).args(["/r", "d"]).output();

    let mut waited_ms = 0u64;
    while dokan2_service_registered() && waited_ms < 60_000 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        waited_ms += 500;
    }

    for attempt in 1..=5 {
        let output = std::process::Command::new(dokanctl).args(["/i", "d"]).output();
        if matches!(&output, Ok(o) if o.status.success()) && dokan2_service_running() {
            return Ok(());
        }
        if attempt < 5 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
    Err("dokanctl /i d did not succeed after 5 attempts".to_string())
}

/// Whether the Dokan2 service is registered at all (running, stopped, or
/// stuck mid-removal) — unlike `dokan2_service_running`, this is `true`
/// even for a wedged `STOP_PENDING` service, which is exactly the state
/// `repair_dokan_service` polls to wait out.
fn dokan2_service_registered() -> bool {
    std::process::Command::new("sc")
        .args(["query", "Dokan2"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// The result of resolving a vault for mounting: the opened/created
/// `Vault`, and — if this was a SafeConsole-enrolled *new* vault — the
/// enrollment context (already used to save `server_info` and upload
/// the recovery code by the time this returns).
pub struct ResolvedVault {
    pub vault: Vault,
    pub connection_token: Option<String>,
}

/// Resolves a vault for mounting: validates the `--connection-token`/
/// `--stdin-passphrase`/`--stdin-raw-password` flag combination, runs
/// SafeConsole enrollment for a brand-new vault when `--connection-token`
/// is given, resolves the passphrase (stdin, env var, or interactive
/// prompt), and opens or creates the vault — saving `server_info` and
/// uploading the recovery code on creation. `program_name` is used only
/// to prefix error messages (e.g. `"vault-mount"` vs `"vault-mount-cbfs"`).
/// Exits the process on any unrecoverable failure, matching every other
/// entry point in these binaries — there's no vault to fall back to.
#[allow(clippy::too_many_arguments)]
/// Opens a vault, trying both password derivations.
///
/// Two schemes exist and a vault records neither. SafeCrypt on macOS and
/// Windows feeds scrypt `hex(SHA-256(password))`; vaults written by the iOS
/// app before it adopted that feed scrypt the password as typed, the way
/// Cryptomator does. Same password, different key - and the only symptom is
/// "wrong password" on a password that is right, which sends the user hunting
/// a typo that does not exist.
///
/// So the answer is not "is this password correct" but "which derivation does
/// this vault use". The scheme that works is recorded, and tried first next
/// time, so the usual case costs one scrypt and only a legacy vault ever pays
/// for two.
///
/// This lives in the engine rather than in one platform's UI on purpose: every
/// caller needs it, and a fix in the macOS app would have left Windows unable
/// to open the same vault.
fn open_with_either_derivation(
    vault_path: &Path,
    path_key: &str,
    registry_key_material: Option<&crate::vault::VaultKeyMaterial>,
    passphrase: &str,
    raw_password: Option<&str>,
) -> Result<Vault, String> {
    const FIELD: &str = "pw_derivation";
    const HASHED: &str = "hashed";
    const VERBATIM: &str = "verbatim";

    let open = |candidate: &str| match registry_key_material {
        Some(km) => Vault::open_with(vault_path, km, candidate),
        None => Vault::open(vault_path, candidate),
    };

    // Candidates in probe order: the derived passphrase, then the password as
    // typed. Nothing to try twice when the caller gave a passphrase directly,
    // or when the two happen to be equal.
    let verbatim = raw_password.filter(|raw| *raw != passphrase);
    let recorded = crate::safeconsole::vault_registry::get_vault_value(path_key, FIELD);

    let mut candidates: Vec<(&str, &str)> = vec![(HASHED, passphrase)];
    if let Some(raw) = verbatim {
        candidates.push((VERBATIM, raw));
        // Recorded as verbatim last time: ask that first and skip a scrypt.
        if recorded.as_deref() == Some(VERBATIM) {
            candidates.reverse();
        }
    }

    let mut first_error: Option<String> = None;
    for (scheme, candidate) in candidates {
        match open(candidate) {
            Ok(vault) => {
                if recorded.as_deref() != Some(scheme) {
                    crate::safeconsole::vault_registry::set_vault_value(path_key, FIELD, scheme);
                    if scheme == VERBATIM {
                        log_line(&format!(
                            "vault at {} uses the pre-hash-free password scheme \
                             (written by an older iOS build)",
                            vault_path.display()
                        ));
                    }
                }
                return Ok(vault);
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }
    Err(first_error.unwrap_or_else(|| "could not open the vault".to_string()))
}

pub fn resolve_vault(
    program_name: &str,
    vault_path: &Path,
    cipher: Option<&str>,
    stdin_passphrase: bool,
    stdin_raw_password: bool,
    connection_token: Option<String>,
    reg_email: Option<String>,
    reg_activation_code: Option<String>,
) -> ResolvedVault {
    // The registry (not the vault folder) is the source of truth for
    // mk.scm/server.scm/vault.scm — materialize them from there first if
    // they're not already on disk, so `Vault::exists_at` (and everything
    // below) sees the real state instead of "no vault" just because the
    // files were purged after the last mount.
    let path_key = vault_path.display().to_string();

    // Key material straight from the registry, in memory — no writing
    // mk.scm/vault.scm into the vault folder just to read them back.
    let registry_key_material = crate::safeconsole::vault_registry::key_material(&path_key);

    // A vault exists if EITHER its files are on disk or the registry can
    // open it. Testing the filesystem alone was the root of a data-loss
    // bug: for a registry-backed vault the files are normally purged, so
    // any hiccup restoring them read as "no vault here" and the caller
    // helpfully created a new one on top, overwriting the master key.
    let vault_exists = Vault::exists_at(&vault_path) || registry_key_material.is_some();

    // Last line of defence. If this machine has a registry entry for
    // this path but we could not assemble usable key material from it,
    // something is wrong with the entry — and the one thing we must not
    // do is treat that as "new vault here" and create over it. Bail out
    // loudly instead; a vault that can't be opened is recoverable, a
    // vault that's been overwritten is not.
    if !vault_exists && crate::safeconsole::vault_registry::has_entry(&path_key) {
        log_line(&format!(
            "{program_name}: REFUSING to create a vault at {} — a registry entry exists for it but \
             its key material is missing or unreadable. Refusing rather than overwriting it.",
            vault_path.display()
        ));
        // "Restore from a backup" is the right advice for lost keys and badly
        // wrong for keys that are sitting there intact behind a dialog that
        // was dismissed. Separate the two.
        #[cfg(target_os = "macos")]
        if crate::safeconsole::keychain::access_was_denied() {
            eprintln!(
                "macOS would not let SafeCrypt read the stored keys for {}. They are still \
                 there. Unlock the vault again and choose \"Always Allow\" when macOS asks - \
                 plain \"Allow\" permits one run only, so the keys are never moved and it \
                 asks again every time.",
                vault_path.display()
            );
            exit(1);
        }
        eprintln!(
            "This machine already knows a vault at {}, but its stored keys could not be read. \
             Restore it from a backup rather than creating a new vault here.",
            vault_path.display()
        );
        exit(1);
    }

    if connection_token.is_some() && stdin_passphrase {
        eprintln!(
            "{program_name}: --connection-token cannot be combined with --stdin-passphrase — \
             SafeConsole password-recovery upload needs the raw password, which --stdin-passphrase \
             never exposes to this process. Use --stdin-raw-password instead for this flow."
        );
        exit(1);
    }

    // Enrollment (register + fetch policy + prompt/read a policy-compliant
    // password) only ever runs for a brand-new vault with a connection
    // token. Re-mounting a vault that already exists — by far the common
    // case, e.g. auto-mount at app startup — never re-enrolls, whether or
    // not a --connection-token was (redundantly) passed: the vault's own
    // safeconsole_server.json already recorded its server at creation
    // time via vault_registry/server_info, so there's nothing left to
    // register.
    let safeconsole_session: Option<SafeConsoleEnrollment> = if !vault_exists {
        if let Some(connect_url) = &connection_token {
            let stdin_password = if stdin_raw_password {
                Some(read_stdin_line(program_name, "password"))
            } else {
                None
            };
            Some(safeconsole_enroll(&path_key, connect_url, reg_email, reg_activation_code, stdin_password))
        } else {
            None
        }
    } else {
        if connection_token.is_some() {
            println!(
                "Note: {} already has a vault — ignoring --connection-token (SafeConsole enrollment only runs for new vaults).",
                vault_path.display()
            );
        }
        None
    };

    // The typed password, kept alongside the derived passphrase so a vault
    // that uses the other derivation can still be opened - see
    // `open_with_either_derivation` below. None when the caller passed a
    // passphrase directly and there is nothing to re-derive from.
    let mut raw_password: Option<String> = None;

    let passphrase = if let Some(enrollment) = &safeconsole_session {
        raw_password = Some(enrollment.raw_password.clone());
        crate::masterkey::hash_password(&enrollment.raw_password)
    } else if stdin_raw_password {
        // Reopening an existing vault with its raw (unhashed) password —
        // this used to only be readable from stdin inside the brand-new-
        // vault enrollment branch above, so a re-mount of an existing
        // SafeConsole-created vault (the normal case any time after the
        // first mount) fell through to the interactive prompt below
        // instead, which hangs forever reading from a piped, non-TTY
        // stdin. Decoupled from `connection_token`/`vault_exists` so it
        // works for any raw-password caller, new vault or existing.
        let raw = read_stdin_line(program_name, "password");
        raw_password = Some(raw.clone());
        crate::masterkey::hash_password(&raw)
    } else if stdin_passphrase {
        // An explicit passphrase: used as given, with no second guess. This is
        // the escape hatch when the probing below picks wrong.
        read_stdin_line(program_name, "passphrase")
    } else {
        let raw = match env::var("VAULT_MOUNT_PASSPHRASE") {
            Ok(p) => p,
            Err(_) => prompt_password_or_exit("Vault passphrase: ", "--stdin-passphrase"),
        };
        raw_password = Some(raw.clone());
        crate::masterkey::hash_password(&raw)
    };

    let mut vault = if vault_exists {
        // Prefer the registry's in-memory key material; fall back to the
        // vault folder for a legacy vault that only exists on disk.
        let opened = open_with_either_derivation(
            vault_path, &path_key, registry_key_material.as_ref(),
            &passphrase, raw_password.as_deref());
        match opened {
            Ok(v) => {
                log_line(&format!(
                    "{program_name}: opened vault at {} (keys from {})",
                    vault_path.display(),
                    if registry_key_material.is_some() { "registry" } else { "disk" }
                ));
                // Only meaningful for the disk fallback now — the
                // registry path never wrote anything to purge.
                crate::safeconsole::vault_registry::purge_local_files(&path_key);
                v
            }
            Err(e) => {
                log_line(&format!(
                    "{program_name}: FAILED to open vault at {}: {e}",
                    vault_path.display()
                ));
                exit(1);
            }
        }
    } else {
        println!("No vault found at {}, creating one.", vault_path.display());
        let vault = Vault::create(vault_path, &passphrase).unwrap_or_else(|e| {
            log_line(&format!(
                "{program_name}: FAILED to create vault at {}: {e}",
                vault_path.display()
            ));
            exit(1);
        });
        log_line(&format!("{program_name}: created vault at {}", vault_path.display()));

        let label = vault_path.file_name().and_then(|n| n.to_str());
        crate::safeconsole::vault_registry::upsert(&vault_path.display().to_string(), label, None, None, None, None);

        if let Some(enrollment) = &safeconsole_session {
            if let Some(connect_url) = &connection_token {
                if let Err(e) = crate::safeconsole::server_info::save(vault_path, connect_url, &enrollment.device_id) {
                    eprintln!("Warning: vault created, but failed to save SafeConsole server info locally: {e}");
                }
            }
            enrollment.upload_recovery_code_if_supported(vault_path);
        }
        // Everything's mirrored into the registry now (upsert/
        // upload_recovery_code_if_supported both call backup_files) — the
        // local files were only ever needed to get here.
        crate::safeconsole::vault_registry::purge_local_files(&vault_path.display().to_string());
        vault
    };
    if let Some(cipher) = cipher {
        vault.default_cipher_suite = crate::ciphersuite::CipherSuite::from_cli_value(cipher);
    }

    ResolvedVault { vault, connection_token }
}

/// Reads one line from stdin, trimming the trailing line ending — shared
/// by every stdin-fed secret (raw password, pre-hashed passphrase,
/// recovery-flow new password) so a read failure is reported consistently
/// (`{program_name}: failed to read {what} from stdin`) instead of each
/// call site panicking with `expect`'s generic message.
/// Materializes `mk.scm`/`server.scm`/`vault.scm` from the registry
/// mirror if they're not already sitting on disk — the registry is the
/// source of truth now, these files are purged again after every
/// operation that needs them (see `purge_local_files` call sites). A
/// no-op if the files are already there, or if there's no registry entry
/// yet (a genuinely new vault).
fn ensure_local_files(vault_path: &Path) {
    if !Vault::exists_at(vault_path) {
        crate::safeconsole::vault_registry::materialize_local_files(&vault_path.display().to_string());
    }
}

/// If Google Authenticator is enabled on this device (mirrored into the
/// registry by the MFC UI — see `vault_registry::totp_secret`), requires
/// a valid `--totp-code=<6 digits>` or `--stdin-totp-code` among `args`
/// before letting the caller proceed to touch any vault key material.
/// No-ops if GA isn't enabled — nobody's forced into this who hasn't
/// opted in. Exits the process on a missing/invalid code, matching this
/// module's other hard-requirement checks. Call this before anything
/// that reads mk.scm/server.scm content (materialize_local_files,
/// ensure_local_files, create_backup_archive, restore_backup_archive) —
/// it's the one gate that closes the "just call SafeCrypt.exe directly
/// and skip the GUI's login screen" bypass.
pub fn require_totp_or_exit(program_name: &str, args: &[String], json_format: bool) {
    let Some(secret) = crate::safeconsole::vault_registry::totp_secret() else {
        return;
    };

    let code = if args.iter().any(|a| a == "--stdin-totp-code") {
        read_stdin_line(program_name, "Google Authenticator code")
    } else if let Some(code) = args.iter().find_map(|a| a.strip_prefix("--totp-code=")) {
        code.to_string()
    } else {
        let msg = format!(
            "{program_name}: this device requires a Google Authenticator code — pass --totp-code=<6 digits> or --stdin-totp-code"
        );
        if json_format {
            println!("{}", serde_json::json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("{msg}");
        }
        exit(1);
    };

    if !crate::safeconsole::totp::verify(&secret, &code) {
        let msg = format!("{program_name}: invalid or expired Google Authenticator code");
        if json_format {
            println!("{}", serde_json::json!({ "ok": false, "error": msg }));
        } else {
            eprintln!("{msg}");
        }
        exit(1);
    }
}

fn read_stdin_line(program_name: &str, what: &str) -> String {
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        eprintln!("{program_name}: failed to read {what} from stdin");
        exit(1);
    }
    line.trim_end_matches(['\r', '\n']).to_string()
}

/// Best-effort report of a `login`/`logout` device event to SafeConsole
/// (`LogEntryType.DeviceLogin`/`DeviceLogout` in the real SDK's
/// `log-entry.js` — see `log_upload::build_system_event_json`'s doc
/// comment) — call on a successful mount (`"login"`) and again on a
/// clean unmount (`"logout"`). Never blocks or fails the caller: silently
/// does nothing if the vault isn't SafeConsole-managed, the device isn't
/// registered, the logger module isn't enabled, or the server is
/// unreachable — this is a nice-to-have audit trail, not something a
/// mount/unmount should ever wait on or fail over.
///
/// Which server to report to is resolved from three places, in order:
/// the vault's own `server.scm`, then the vault registry, then
/// `--connection-token`.
///
/// The registry step is not redundant — it's the only one that works for
/// a normal UI mount. `server.scm` is deleted from the vault directory by
/// `purge_local_files` once the registry becomes the source of truth for
/// a vault, and the UI stopped passing `--connection-token` for
/// existing-vault mounts (see `resolve_vault`'s doc comment on why). With
/// only the first and third sources, this function returned early on
/// every single UI mount and unmount, so a SafeConsole-managed vault
/// silently reported no `login`/`logout` at all.
/// Which vault a device-scoped CLI command (`policy`, `status`, `info`,
/// `password-reset`, `change-password`) should act on.
///
/// These commands used to need no vault at all, because the SafeConsole
/// identity was device-wide. It is per-vault now — a machine can hold
/// several vaults registered at different times or against different
/// tenants — so each command has to say which one it means.
///
/// `--vault=` accepts either form: an `SC…` serial is looked up in the
/// registry (that is the key the registry is organised by, and what a
/// UI would naturally have), anything else is treated as a folder path.
/// Omitted, it resolves to the only registered vault; with more than one
/// registered, that is ambiguous and the caller is told to pick.
fn resolve_cli_vault(args: &[String]) -> Result<String, String> {
    let explicit = args.iter().find_map(|a| a.strip_prefix("--vault="));

    if let Some(value) = explicit {
        let value = value.trim();
        if value.is_empty() {
            return Err("--vault= was given with no value".to_string());
        }
        if let Some(entry) = crate::safeconsole::vault_registry::list()
            .into_iter()
            .find(|e| e.serial.eq_ignore_ascii_case(value))
        {
            return Ok(entry.path);
        }
        return Ok(value.to_string());
    }

    let registered = crate::safeconsole::vault_registry::list();
    match registered.len() {
        0 => Err("no vaults are registered on this machine".to_string()),
        1 => Ok(registered.into_iter().next().unwrap().path),
        _ => {
            let choices: Vec<String> = registered
                .iter()
                .map(|e| format!("{} ({})", e.serial, e.path))
                .collect();
            Err(format!(
                "several vaults are registered — pass --vault=<serial or path> to pick one: {}",
                choices.join(", ")
            ))
        }
    }
}

/// The `connect_url` recorded for this vault in the shared vault
/// registry, which is where it actually lives for any vault the UI
/// created or claimed (`vault_registry::upsert` writes it there).
/// Path comparison is case-insensitive and tolerant of a trailing
/// separator, since the caller's path came off a command line.
fn registered_connect_url(vault_path: &Path) -> Option<String> {
    let wanted = vault_path.display().to_string();
    let wanted = wanted.trim_end_matches(['\\', '/']).to_lowercase();
    crate::safeconsole::vault_registry::list()
        .into_iter()
        .find(|entry| entry.path.trim_end_matches(['\\', '/']).to_lowercase() == wanted)
        .and_then(|entry| entry.connect_url)
        .filter(|url| !url.is_empty())
}

pub fn report_device_event(vault_path: &Path, connection_token: Option<&str>, event_type: &str) {
    let connect_url = crate::safeconsole::server_info::load(vault_path)
        .map(|info| info.connect_url)
        .filter(|url| !url.is_empty())
        .or_else(|| registered_connect_url(vault_path))
        .or_else(|| connection_token.map(str::to_string));
    let Some(connect_url) = connect_url else {
        log_debug(&format!(
            "no SafeConsole server on file for {} — skipping '{event_type}' event",
            vault_path.display()
        ));
        return;
    };

    let vault_key = vault_path.display().to_string();
    let Some((key_pem, cert_der)) = crate::safeconsole::cert_store::load(&vault_key) else { return };
    let device_id = crate::safeconsole::cert_store::get_or_create_device_id(&vault_key);

    let Ok(connect_info) = crate::safeconsole::discovery::discover(&connect_url) else { return };
    let session_url = connect_info.session_url();

    let Ok(config) = crate::safeconsole::config::get_configuration(session_url, &device_id, &cert_der, &key_pem) else { return };
    let Some(cert_id) = config.logger.filter(|m| m.enabled).and_then(|m| m.certificate) else { return };

    let info = crate::safeconsole::device_info::DeviceInfo::new(device_id.clone());
    match crate::safeconsole::log_upload::upload_system_event(
        session_url,
        &device_id,
        &cert_der,
        &key_pem,
        &cert_id,
        event_type,
        &info.user,
        &info.computer_name,
        &info.computer_os,
        &info.machine_id,
    ) {
        Ok(()) => log_line(&format!("reported '{event_type}' event to SafeConsole")),
        Err(e) => log_line(&format!("failed to report '{event_type}' event to SafeConsole: {e}")),
    }
}

/// Drains `file_monitor`'s queue (populated by the mount engine's own
/// filesystem callbacks — create/write/delete/rename), appends it as
/// JSON lines to a local activity log, and — when this device is
/// registered with SafeConsole and the logger module is enabled —
/// uploads the same events to SafeConsole. Runs forever on its own
/// thread; safe to spawn even if the caller's filesystem callbacks don't
/// report any events (it'll just never have anything to drain).
pub fn spawn_activity_log_thread(vault_path: PathBuf, connection_token: Option<String>) {
    struct LogUploadCtx {
        session_url: String,
        device_id: String,
        cert_der: Vec<u8>,
        key_pem: String,
        cert_id: String,
        user: String,
        computer: String,
    }
    // Same three-source resolution as report_device_event — a UI mount
    // passes no --connection-token and has no server.scm on disk, so
    // without the registry step this context was always None and file
    // activity never reached SafeConsole either.
    let resolved_url: Option<String> = crate::safeconsole::server_info::load(&vault_path)
        .map(|info| info.connect_url)
        .filter(|url| !url.is_empty())
        .or_else(|| registered_connect_url(&vault_path))
        .or_else(|| connection_token.clone());
    let log_upload_ctx: Option<LogUploadCtx> = resolved_url.as_deref().and_then(|url| {
        let vault_key = vault_path.display().to_string();
        let (key_pem, cert_der) = crate::safeconsole::cert_store::load(&vault_key)?;
        let device_id = crate::safeconsole::cert_store::get_or_create_device_id(&vault_key);
        let connect_info = crate::safeconsole::discovery::discover(url).ok()?;
        let session_url = connect_info.session_url().to_string();
        let config = crate::safeconsole::config::get_configuration(&session_url, &device_id, &cert_der, &key_pem).ok()?;
        let cert_id = config.logger.filter(|m| m.enabled).and_then(|m| m.certificate)?;
        Some(LogUploadCtx {
            session_url,
            device_id,
            cert_der,
            key_pem,
            cert_id,
            user: env::var("USERNAME").unwrap_or_else(|_| "unknown-user".to_string()),
            computer: env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-host".to_string()),
        })
    });
    if resolved_url.is_some() {
        println!(
            "SafeConsole event-log upload: {}",
            if log_upload_ctx.is_some() {
                "enabled"
            } else {
                "unavailable (device not registered, logger module disabled, or server unreachable) — logging locally only"
            }
        );
    }

    let vault_path_for_log = vault_path.display().to_string();
    std::thread::spawn(move || {
        let log_path = crate::logging::data_root().join("activity.log");
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let events = crate::file_monitor::poll();
            if events.is_empty() {
                continue;
            }
            let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) else {
                continue;
            };
            use std::io::Write;
            for ev in &events {
                let (kind, renamed_from) = match &ev.kind {
                    crate::file_monitor::FileEventKind::Created => ("created", None),
                    crate::file_monitor::FileEventKind::Modified => ("modified", None),
                    crate::file_monitor::FileEventKind::Deleted => ("deleted", None),
                    crate::file_monitor::FileEventKind::Opened => ("opened", None),
                    crate::file_monitor::FileEventKind::Renamed { from } => ("renamed", Some(from.as_str())),
                };
                let line = serde_json::json!({
                    "vault": vault_path_for_log,
                    "kind": kind,
                    "path": ev.path,
                    "renamed_from": renamed_from,
                    "ts": chrono::Utc::now().to_rfc3339(),
                });
                let _ = writeln!(file, "{line}");
            }

            if let Some(ctx) = &log_upload_ctx {
                match crate::safeconsole::log_upload::upload_events(
                    &ctx.session_url,
                    &ctx.device_id,
                    &ctx.cert_der,
                    &ctx.key_pem,
                    &ctx.cert_id,
                    &ctx.user,
                    &ctx.computer,
                    &events,
                ) {
                    Ok(0) => {}
                    Ok(n) => println!("Uploaded {n} file event(s) to SafeConsole."),
                    Err(e) => eprintln!("Warning: SafeConsole event-log upload failed: {e}"),
                }
            }
        }
    });
}
