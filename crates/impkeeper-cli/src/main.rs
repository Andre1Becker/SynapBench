use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use impkeeper_core::clock::SystemClock;
use impkeeper_core::ids::SystemRandom;
use impkeeper_core::live::LiveCallPolicy;
use impkeeper_security::audit::AuditLog;
use impkeeper_security::scanner::SecretScanner;
use impkeeper_storage::{Database, ReplayOutcome};
use serde_json::json;

mod broker_grant;
mod browser_fixture;
mod certificate;
mod doctor;
mod dry_run;
mod enrollment;
mod extension_command;
mod extension_package;
mod handoff_fixture;
mod live_smoke;
mod live_smoke_fixture;
mod mcp_fixture;
mod orchestrator_fixture;
mod pool_fixture;
mod provider_consent;
mod provider_fixture;
mod provider_route;
mod run;
mod runtime_fixture;
mod security_fixture;
mod serve;
mod shell_fixture;
mod subscription_auth;
mod subscription_fixture;
mod telemetry_policy;
mod telemetry_prune;
mod telemetry_report;
mod vault_command;

#[derive(Debug, Parser)]
#[command(name = "impkeeper", version, about = "ImpKeeper foundation CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Apply pending SQLite migrations to a database file.
    Migrate {
        #[arg(long)]
        db: PathBuf,
    },
    /// Replay redacted task events from a signed cursor.
    Replay {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        project: String,
        #[arg(long)]
        task: String,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Fail unless live provider calls are disabled in this environment.
    AssertLiveCallsDisabled,
    /// Verify the append-only audit hash chain.
    AuditVerify {
        #[arg(long)]
        db: PathBuf,
    },
    /// Run read-only offline installation checks (human text or `--json`) against the database and data directory.
    Doctor(doctor::DoctorArgs),
    /// Run the reproducible WP02 policy/vault/broker/audit fixture.
    SecurityFixture {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        audit_db: PathBuf,
    },
    /// Run the reproducible WP03 provider adapter/catalog/consent fixture.
    ProviderFixture {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        audit_db: PathBuf,
    },
    /// Run the reproducible WP03 live-smoke policy and ledger fixture.
    LiveSmokeFixture {
        #[arg(long)]
        dir: PathBuf,
        /// Overwrite an existing live-smoke ledger in the fixture directory.
        #[arg(long)]
        reset: bool,
    },
    /// Run one explicit live provider smoke through the HTTPS transport.
    LiveSmoke(live_smoke::LiveSmokeArgs),
    /// Clear a latched `cost_unknown` flag of one live-smoke route after the owner confirmed no charge at the provider (`--confirm-no-charge`); spend, `over_limit` and run records stay unchanged.
    LiveSmokeReview(live_smoke::LiveSmokeReviewArgs),
    /// Log in to an experimental subscription OAuth route (OpenAI device flow, Anthropic setup-token import, Gemini/Antigravity loopback PKCE) into the local token store.
    SubscriptionAuth(subscription_auth::SubscriptionAuthArgs),
    /// Show the resolved public OAuth client configuration (env override → local app source → built-in default) of a subscription route.
    SubscriptionClientId {
        /// Subscription provider id (`openai`, `anthropic` or `gemini`).
        #[arg(long)]
        provider: String,
    },
    /// Run the reproducible WP03 subscription OAuth route fixture.
    SubscriptionFixture {
        #[arg(long)]
        dir: PathBuf,
        /// Overwrite an existing fixture token store and ledger in the directory.
        #[arg(long)]
        reset: bool,
    },
    /// Run the offline WP04 read-only runtime fixture.
    RuntimeFixture {
        #[arg(long, value_enum, default_value = "citation")]
        scenario: runtime_fixture::Scenario,
    },
    /// Run one eligible durable task through the headless runner on a loopback provider route.
    Run(run::RunArgs),
    /// Run the long-running single-project service loop over the durable queue on a loopback provider route.
    Serve(Box<serve::ServeArgs>),
    /// Add, revoke or list durable WP02 broker grants.
    BrokerGrant(broker_grant::BrokerGrantArgs),
    /// Create a sealed operator vault, store one credential from standard input or list credential metadata.
    Vault(vault_command::VaultArgs),
    /// Catalog an `openai_compatible` route model and grant, revoke or list its WP03 consent.
    ProviderConsent(provider_consent::ProviderConsentArgs),
    /// Issue, show or reissue the one-time device enrollment token file for `impkeeper serve`.
    Enrollment(enrollment::EnrollmentArgs),
    /// Install, inspect, review, activate, load, deactivate or revoke a local skill in an existing service database.
    Extension(extension_command::ExtensionArgs),
    /// Generate a self-signed LAN TLS certificate/key pair for `impkeeper serve`.
    Certificate(certificate::CertificateArgs),
    /// Run the offline WP04 MCP client fixture.
    McpFixture {
        #[arg(long, value_enum, default_value = "stdio-discover")]
        scenario: mcp_fixture::Scenario,
    },
    /// Run the offline WP04 coding or smart-home dry-run fixture.
    DryRun {
        #[arg(long, value_enum, default_value = "coding-dry-run")]
        scenario: dry_run::Scenario,
    },
    /// Run the offline WP04/WP05 handoff workflow fixture.
    HandoffFixture {
        #[arg(long, value_enum, default_value = "parallel-join")]
        scenario: handoff_fixture::Scenario,
    },
    /// Run the offline WP04 browser tool fixture.
    BrowserFixture {
        #[arg(long, value_enum, default_value = "profile-isolation")]
        scenario: browser_fixture::Scenario,
    },
    /// Run the offline WP04 bounded worker-pool fixture.
    PoolFixture {
        #[arg(long, value_enum, default_value = "workflow-contention")]
        scenario: pool_fixture::Scenario,
    },
    /// Run the offline WP04 allowlisted shell tool fixture.
    ShellFixture {
        #[arg(long, value_enum, default_value = "allowed-command")]
        scenario: shell_fixture::Scenario,
    },
    /// Run the offline WP05 orchestrator fixture.
    OrchestratorFixture {
        #[arg(long, value_enum, default_value = "queue-leases")]
        scenario: orchestrator_fixture::Scenario,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        receiver_db: Option<PathBuf>,
    },
    /// Print the labelled WP10 task usage report or linked trace (human text or `--json`) and optionally write a redacted export.
    UsageReport(telemetry_report::UsageReportArgs),
    /// Dry-run or confirm a bounded WP10 task-event retention deletion over the existing retention floor.
    TelemetryPrune(telemetry_prune::TelemetryPruneArgs),
    /// Set, clear or show the per-project WP10 telemetry retention policy (`--set`, `--clear` or `--show`).
    RetentionPolicy(telemetry_policy::RetentionPolicyArgs),
    /// Fail when any canary value appears under a directory.
    ScanCanaries {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        canary: String,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Migrate { db } => {
            let clock = SystemClock;
            let mut database = Database::open(&db)?;
            let applied = database.migrate(&clock)?;
            let version = database.schema_version()?;
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "applied": applied,
                    "schema_version": version
                }))?
            );
        }
        Command::Replay {
            db,
            project,
            task,
            cursor,
        } => {
            let clock = SystemClock;
            let mut random = SystemRandom;
            let database = Database::open_migrated(&db, &clock, &mut random)?;
            match database.replay(&project, &task, cursor.as_deref())? {
                ReplayOutcome::Events(page) => {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "events": page.events,
                            "next_cursor": page.next_cursor
                        }))?
                    );
                }
                ReplayOutcome::ResyncRequired {
                    cursor_seq,
                    min_seq,
                } => {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "resync_required": true,
                            "cursor_seq": cursor_seq,
                            "min_seq": min_seq
                        }))?
                    );
                }
            }
        }
        Command::AuditVerify { db } => {
            let clock = SystemClock;
            let audit = AuditLog::open(&db, std::sync::Arc::new(clock))?;
            let entries = audit.verify_chain()?;
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "valid": true,
                    "entries": entries.len(),
                    "head_hash": audit.head_hash()?
                }))?
            );
        }
        Command::Doctor(args) => {
            return Ok(doctor::doctor_command(&args));
        }
        Command::SecurityFixture { dir, audit_db } => {
            let result = security_fixture::run_security_fixture(&dir, &audit_db)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::ProviderFixture { dir, audit_db } => {
            let result = provider_fixture::run_provider_fixture(&dir, &audit_db)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::LiveSmokeFixture { dir, reset } => {
            let result = live_smoke_fixture::run_live_smoke_fixture(&dir, reset)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::LiveSmoke(args) => {
            let result = live_smoke::run_live_smoke_command(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::LiveSmokeReview(args) => {
            let result = live_smoke::run_live_smoke_review_command(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SubscriptionAuth(args) => {
            let result = subscription_auth::run_subscription_auth_command(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SubscriptionClientId { provider } => {
            let result = subscription_auth::run_subscription_client_id_command(&provider)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::SubscriptionFixture { dir, reset } => {
            let result = subscription_fixture::run_subscription_fixture(&dir, reset)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::RuntimeFixture { scenario } => {
            println!("{}", runtime_fixture::run(scenario)?);
        }
        Command::Run(args) => {
            let outcome = run::run_command(&args)?;
            println!("{}", serde_json::to_string(&outcome)?);
        }
        Command::Serve(args) => {
            return serve::serve_command(&args);
        }
        Command::BrokerGrant(args) => {
            let result = broker_grant::run(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Vault(args) => {
            let result = vault_command::run(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::ProviderConsent(args) => {
            let result = provider_consent::run(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Enrollment(args) => {
            let result = enrollment::run(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Extension(args) => {
            let result = extension_command::run(&args).map_err(|label| match label {
                // The only rule behind this label is a revoked scope.
                "extension_scope_restricted" => {
                    "extension_scope_restricted: this extension version is revoked"
                }
                label => label,
            })?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Certificate(args) => {
            let result = certificate::run(&args)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::McpFixture { scenario } => {
            println!("{}", mcp_fixture::run(scenario)?);
        }
        Command::DryRun { scenario } => {
            println!("{}", dry_run::run(scenario)?);
        }
        Command::HandoffFixture { scenario } => {
            println!("{}", handoff_fixture::run(scenario)?);
        }
        Command::BrowserFixture { scenario } => {
            println!("{}", browser_fixture::run(scenario)?);
        }
        Command::PoolFixture { scenario } => {
            println!("{}", pool_fixture::run(scenario)?);
        }
        Command::ShellFixture { scenario } => {
            println!("{}", shell_fixture::run(scenario)?);
        }
        Command::OrchestratorFixture {
            scenario,
            db,
            receiver_db,
        } => {
            let result = orchestrator_fixture::run(scenario, db, receiver_db)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::UsageReport(args) => {
            return Ok(telemetry_report::usage_report_command(&args));
        }
        Command::TelemetryPrune(args) => {
            return Ok(telemetry_prune::telemetry_prune_command(&args));
        }
        Command::RetentionPolicy(args) => {
            return Ok(telemetry_policy::retention_policy_command(&args));
        }
        Command::ScanCanaries { dir, canary } => {
            let scanner = SecretScanner::new([canary])?;
            let report = scanner.scan_dir(&dir)?;
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "clean": report.is_clean(),
                    "files_scanned": report.files_scanned,
                    "findings": report.findings.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()
                }))?
            );
            if !report.is_clean() {
                return Err("canary found: scan gate fails closed".into());
            }
        }
        Command::AssertLiveCallsDisabled => {
            let policy = LiveCallPolicy::from_env();
            match policy.disabled_label() {
                Some(label) => println!("live calls disabled: {label}"),
                None => {
                    return Err(
                        "live provider calls are authorized in this environment; default CI must stay local"
                            .into(),
                    );
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
