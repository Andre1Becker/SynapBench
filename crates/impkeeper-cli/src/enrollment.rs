//! Operator one-time enrollment-token and paired-device command group
//! (`enrollment ...`).

use std::path::PathBuf;
use std::sync::Arc;

use clap::{ArgGroup, Args, Subcommand};
use impkeeper_core::clock::{Clock, SystemClock};
use impkeeper_security::audit::{AuditAction, AuditInput, AuditLog};
use impkeeper_security::enrollment::{
    generate_enrollment_token, read_enrollment_token_file, rotate_enrollment_token_file,
    write_new_enrollment_token_file,
};
use impkeeper_security::enrollment_store::EnrollmentTokenStore;
use impkeeper_security::session_store::SessionStore;
use serde_json::{Value, json};

#[derive(Debug, Args)]
pub struct EnrollmentArgs {
    #[command(subcommand)]
    pub command: EnrollmentCommand,
}

#[derive(Debug, Subcommand)]
pub enum EnrollmentCommand {
    /// Generate a new one-time enrollment token file (mode 0600).
    Issue(EnrollmentTokenFileArgs),
    /// Print the validated one-time enrollment token for the enrollment header.
    Show(EnrollmentTokenFileArgs),
    /// Replace an existing one-time enrollment token file with a fresh token atomically.
    Reissue(EnrollmentTokenFileArgs),
    /// List the paired devices of a service session store (no tokens).
    Devices(SessionStoreArgs),
    /// Revoke one paired device; effective at once, also while the service runs.
    Revoke(RevokeDeviceArgs),
    /// Lost device, service stopped: revoke all pending tokens and all paired sessions.
    Contain(ContainArgs),
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("pending").required(true)
    .args(["enrollment_token_store", "no_enrollment_token_store"])))]
pub struct ContainArgs {
    #[command(flatten)]
    pub store: SessionStoreArgs,
    /// Durable store the service uses (`--api-enrollment-token-store`).
    #[arg(long)]
    pub enrollment_token_store: Option<PathBuf>,
    /// The service runs without a durable enrollment-token store.
    #[arg(long)]
    pub no_enrollment_token_store: bool,
    /// Existing service audit database (`--api-audit-db`).
    #[arg(long)]
    pub audit_db: PathBuf,
    /// Operator confirmation that the service is stopped (not verified).
    #[arg(long, required = true)]
    pub service_stopped: bool,
}

#[derive(Debug, Args)]
pub struct SessionStoreArgs {
    /// Path of the service session store (`--api-session-store`, default `<db>.sessions`).
    #[arg(long)]
    pub session_store: PathBuf,
}

#[derive(Debug, Args)]
pub struct RevokeDeviceArgs {
    #[command(flatten)]
    pub store: SessionStoreArgs,
    /// Session id shown by `enrollment devices`.
    #[arg(long)]
    pub session: String,
    /// Existing service audit database; without it the revocation is not audited.
    #[arg(long)]
    pub audit_db: Option<PathBuf>,
}

fn existing_store_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_file() && metadata.len() > 0)
}

/// Opens an existing store only, so a mistyped path creates no empty file.
fn open_store(args: &SessionStoreArgs) -> Result<SessionStore, Box<dyn std::error::Error>> {
    if !existing_store_file(&args.session_store) {
        return Err("session store not found".into());
    }
    Ok(SessionStore::open(&args.session_store)?)
}

fn revoke(args: &RevokeDeviceArgs) -> Result<Value, Box<dyn std::error::Error>> {
    let sessions = open_store(&args.store)?;
    if sessions.by_id(&args.session)?.is_none() {
        return Err("session not found".into());
    }
    let audit = match &args.audit_db {
        Some(path) => Some(
            AuditLog::open_existing(path, Arc::new(SystemClock))
                .map_err(|_| "audit database unavailable; nothing revoked")?,
        ),
        None => None,
    };
    let record = |outcome: &str| {
        audit.as_ref().map_or(Ok(()), |audit| {
            audit
                .append(AuditInput {
                    project_id: None,
                    actor: "operator-host".into(),
                    action: AuditAction::SessionRevoked,
                    target: "enrollment revoke".into(),
                    outcome: outcome.into(),
                    detail: json!({ "target_session": args.session }),
                })
                .map(|_| ())
        })
    };
    record("started").map_err(|_| "audit write failed; nothing revoked")?;
    if !sessions.revoke(&args.session)? {
        return Err("session not found".into());
    }
    record("completed").map_err(|_| "session revoked, but the outcome audit write failed")?;
    Ok(json!({ "session_id": args.session, "revoked": true, "audited": audit.is_some() }))
}

/// Revokes pending tokens first, then every session. The stores are separate
/// files, so this is not atomic: every failure names what did not complete and
/// a rerun is safe.
fn contain(args: &ContainArgs) -> Result<Value, Box<dyn std::error::Error>> {
    // Open every store before the first mutation.
    let sessions = open_store(&args.store)?;
    let tokens = match &args.enrollment_token_store {
        Some(path) if !existing_store_file(path) => {
            return Err("enrollment token store is not an existing nonempty file".into());
        }
        Some(path) => Some(EnrollmentTokenStore::open(path)?),
        None => None,
    };
    let clock = Arc::new(SystemClock);
    let now = clock.now_unix_seconds();
    let audit = AuditLog::open_existing(&args.audit_db, clock)
        .map_err(|_| "audit database unavailable; nothing revoked")?;
    let record = |outcome: &str, detail: Value| {
        audit.append(AuditInput {
            project_id: None,
            actor: "operator-host".into(),
            action: AuditAction::SessionRevoked,
            target: "enrollment contain".into(),
            outcome: outcome.into(),
            detail,
        })
    };
    // Audit before mutation: without an audit row nothing changes.
    record(
        "started",
        json!({ "durable_pending_store": tokens.is_some() }),
    )
    .map_err(|_| "audit write failed; nothing revoked")?;

    let pending = tokens.as_ref().map(|store| store.revoke_pending(now));
    // Sessions are revoked even when the pending-token step failed.
    let revoked = sessions.revoke_all();
    let pending_count = pending.as_ref().and_then(|r| r.as_ref().ok()).copied();
    let session_count = revoked.as_ref().ok().copied();
    let failed = matches!(pending, Some(Err(_))) || revoked.is_err();
    let audited = record(
        if failed { "partial" } else { "completed" },
        json!({ "pending_revoked": pending_count, "sessions_revoked": session_count }),
    )
    .is_ok();
    if failed || !audited {
        let show = |count: Option<u64>| count.map_or("FAILED".to_string(), |n| n.to_string());
        let pending_text = if tokens.is_some() {
            show(pending_count)
        } else {
            "no durable store".to_string()
        };
        return Err(format!(
            "containment incomplete: pending_revoked={pending_text}, sessions_revoked={}, \
             outcome_audited={audited}; keep the service stopped and rerun",
            show(session_count)
        )
        .into());
    }
    Ok(json!({
        "contained": true,
        "pending_revoked": pending_count,
        "sessions_revoked": session_count,
        // The bootstrap token file is never touched here.
        "bootstrap_token_file": "unchanged; run `enrollment reissue` before restart",
    }))
}

#[derive(Debug, Args)]
pub struct EnrollmentTokenFileArgs {
    /// Path of the one-time enrollment token file (outside the repository).
    #[arg(long)]
    pub token_file: PathBuf,
}

pub fn run(args: &EnrollmentArgs) -> Result<Value, Box<dyn std::error::Error>> {
    match &args.command {
        EnrollmentCommand::Issue(file) => {
            let token = generate_enrollment_token()?;
            write_new_enrollment_token_file(&file.token_file, &token)?;
            Ok(json!({
                "token_file": file.token_file.display().to_string(),
                "issued": true
            }))
        }
        EnrollmentCommand::Show(file) => {
            let token = read_enrollment_token_file(&file.token_file)?;
            Ok(json!({
                "token_file": file.token_file.display().to_string(),
                "enrollment_token": token
            }))
        }
        EnrollmentCommand::Devices(args) => {
            let devices: Vec<Value> = open_store(args)?
                .list()?
                .into_iter()
                .map(|device| {
                    json!({
                        "session_id": device.session_id,
                        "device_name": device.device_name,
                        "created_at": device.created_at,
                        "expires_at": device.expires_at,
                        "revoked": device.revoked,
                    })
                })
                .collect();
            Ok(json!({ "devices": devices }))
        }
        EnrollmentCommand::Revoke(args) => revoke(args),
        EnrollmentCommand::Contain(args) => contain(args),
        EnrollmentCommand::Reissue(file) => {
            rotate_enrollment_token_file(&file.token_file)?;
            Ok(json!({
                "token_file": file.token_file.display().to_string(),
                "reissued": true
            }))
        }
    }
}
