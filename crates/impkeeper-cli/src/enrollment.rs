//! Operator one-time enrollment-token and paired-device command group
//! (`enrollment ...`).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use impkeeper_security::enrollment::{
    generate_enrollment_token, read_enrollment_token_file, rotate_enrollment_token_file,
    write_new_enrollment_token_file,
};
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
}

/// Opens an existing store only, so a mistyped path creates no empty file.
fn open_store(args: &SessionStoreArgs) -> Result<SessionStore, Box<dyn std::error::Error>> {
    if !args.session_store.is_file() {
        return Err("session store not found".into());
    }
    Ok(SessionStore::open(&args.session_store)?)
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
        EnrollmentCommand::Revoke(args) => {
            if !open_store(&args.store)?.revoke(&args.session)? {
                return Err("session not found".into());
            }
            Ok(json!({ "session_id": args.session, "revoked": true }))
        }
        EnrollmentCommand::Reissue(file) => {
            rotate_enrollment_token_file(&file.token_file)?;
            Ok(json!({
                "token_file": file.token_file.display().to_string(),
                "reissued": true
            }))
        }
    }
}
