use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use impkeeper_core::redaction::Redactor;
use thiserror::Error;

use crate::approvals::{ApprovalError, ApprovalOutcome, ApprovalScope, ApprovalStore};

fn safe_component(name: &str) -> bool {
    let path = Path::new(name);
    !name.is_empty()
        && name.len() <= 128
        && !path.is_absolute()
        && {
            let mut components = path.components();
            matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
        }
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn upload_binding(
    scope: &ApprovalScope,
    project_id: &str,
    host: Option<&str>,
    filename: &str,
) -> bool {
    scope.project_id == project_id
        && scope.tool == "browser"
        && scope.operation == "browser_upload"
        && host.is_none_or(|host| scope.target == host)
        && scope
            .parameters
            .get("file")
            .and_then(|value| value.as_str())
            == Some(filename)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrowserError {
    #[error("browser profile access denied")]
    ProfileDenied,
    #[error("upload requires an approved upload request")]
    UploadDenied,
    #[error("download path denied")]
    DownloadDenied,
    #[error("I/O error")]
    Io,
}

/// Detailed outcome of an approval-bound browser upload. The upload sink is
/// written only when the exact scope was revalidated as approved.
#[derive(Debug, PartialEq, Eq)]
pub enum UploadOutcome {
    Approved,
    AwaitingDecision,
    Consumed,
    Invalid,
}

/// Per-project browser profile fixture (TOL-04). Profiles and cookies are
/// isolated by project; no personal profile is inherited.
pub struct BrowserFixture {
    profiles: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    downloads_root: PathBuf,
    upload_sink: Mutex<Vec<String>>,
    approvals: Arc<ApprovalStore>,
    redactor: Redactor,
}

impl BrowserFixture {
    pub fn new(
        downloads_root: PathBuf,
        approvals: Arc<ApprovalStore>,
        redactor: Redactor,
    ) -> Result<Self, BrowserError> {
        fs::create_dir_all(&downloads_root).map_err(|_| BrowserError::Io)?;
        Ok(Self {
            profiles: Mutex::new(BTreeMap::new()),
            downloads_root,
            upload_sink: Mutex::new(Vec::new()),
            approvals,
            redactor,
        })
    }

    pub fn create_profile(&self, project_id: &str) {
        self.profiles
            .lock()
            .expect("profiles lock")
            .entry(project_id.to_string())
            .or_default();
    }

    pub fn set_cookie(&self, project_id: &str, site: &str, cookie: &str) {
        self.profiles
            .lock()
            .expect("profiles lock")
            .entry(project_id.to_string())
            .or_default()
            .insert(site.to_string(), cookie.to_string());
    }

    /// Only the owning project's profile is reachable; project A cannot see
    /// project B's profile or cookies.
    pub fn read_cookie(
        &self,
        project_id: &str,
        site: &str,
    ) -> Result<Option<String>, BrowserError> {
        let profiles = self.profiles.lock().expect("profiles lock");
        let Some(profile) = profiles.get(project_id) else {
            return Err(BrowserError::ProfileDenied);
        };
        Ok(profile.get(site).cloned())
    }

    /// Sanitize browser activity (cookies, auth headers, passwords) before it
    /// can reach model context, events or logs.
    pub fn sanitize_activity(&self, activity: &str) -> String {
        self.redactor.redact_str(activity)
    }

    /// Assisted login keeps the password out of the prompt/model context and
    /// returns only a sanitized status string. A missing profile or a
    /// credential the redactor cannot redact is refused without storing a
    /// cookie.
    pub fn assisted_login(&self, project_id: &str, site: &str, password: &str) -> String {
        let profile_exists = self
            .profiles
            .lock()
            .expect("profiles lock")
            .contains_key(project_id);
        if !profile_exists || password.is_empty() {
            return self.sanitize_activity(&format!("assisted login for {site} denied"));
        }
        let redacted = self.redactor.redact_str(password);
        if redacted == password || redacted.contains(password) {
            return self.sanitize_activity(&format!(
                "assisted login for {site} denied: credential not redactable"
            ));
        }
        let cookie = format!("session={redacted}");
        self.set_cookie(project_id, site, &cookie);
        let activity =
            format!("assisted login for {site} completed; password={password}; cookie={cookie}");
        self.sanitize_activity(&activity)
    }

    pub fn request_upload(
        &self,
        project_id: &str,
        filename: &str,
        approval_id: &str,
        scope: &ApprovalScope,
    ) -> Result<(), BrowserError> {
        match self.upload_checked(project_id, None, filename, approval_id, scope) {
            UploadOutcome::Approved => Ok(()),
            _ => Err(BrowserError::UploadDenied),
        }
    }

    pub fn upload_count(&self) -> usize {
        self.upload_sink.lock().expect("upload sink lock").len()
    }

    /// Revalidate an upload approval bound to the exact project, tool,
    /// operation, host and file, require a one-time approval, and record the
    /// upload only when approved. Returns a detailed outcome so the runtime
    /// can distinguish a pending wait from a denial.
    pub fn request_upload_checked(
        &self,
        project_id: &str,
        host: &str,
        filename: &str,
        approval_id: &str,
        scope: &ApprovalScope,
    ) -> UploadOutcome {
        self.upload_checked(project_id, Some(host), filename, approval_id, scope)
    }

    fn upload_checked(
        &self,
        project_id: &str,
        host: Option<&str>,
        filename: &str,
        approval_id: &str,
        scope: &ApprovalScope,
    ) -> UploadOutcome {
        if !upload_binding(scope, project_id, host, filename) {
            return UploadOutcome::Invalid;
        }
        let one_time = self
            .approvals
            .get(approval_id)
            .is_some_and(|approval| approval.one_time);
        if !one_time {
            return UploadOutcome::Invalid;
        }
        match self.approvals.revalidate(approval_id, scope) {
            Ok(ApprovalOutcome::Approved { .. }) => {
                self.upload_sink
                    .lock()
                    .expect("upload sink lock")
                    .push(filename.to_string());
                UploadOutcome::Approved
            }
            Ok(ApprovalOutcome::AwaitingDecision) => UploadOutcome::AwaitingDecision,
            Err(ApprovalError::AlreadyConsumed) => UploadOutcome::Consumed,
            Err(_) => UploadOutcome::Invalid,
        }
    }

    /// Download into the project's own directory. Names must be single plain
    /// components; traversal, absolute names and symlinks are rejected before
    /// any write.
    pub fn download(
        &self,
        project_id: &str,
        filename: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, BrowserError> {
        if !safe_component(project_id) || !safe_component(filename) {
            return Err(BrowserError::DownloadDenied);
        }
        let canon_root = fs::canonicalize(&self.downloads_root).map_err(|_| BrowserError::Io)?;
        let dir = self.downloads_root.join(project_id);
        fs::create_dir_all(&dir).map_err(|_| BrowserError::Io)?;
        let canon_dir = fs::canonicalize(&dir).map_err(|_| BrowserError::Io)?;
        if canon_dir.parent() != Some(canon_root.as_path()) {
            return Err(BrowserError::DownloadDenied);
        }
        let target = canon_dir.join(filename);
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW);
        let mut file = options.open(&target).map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                BrowserError::DownloadDenied
            } else {
                BrowserError::Io
            }
        })?;
        file.write_all(bytes).map_err(|_| BrowserError::Io)?;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use impkeeper_core::clock::FixedClock;
    use serde_json::json;

    const COOKIE_B: &str = "CANARY_COOKIE_B_44AA";
    const PASSWORD_A: &str = "CANARY_PASSWORD_A_88FE";

    fn fixture() -> (tempfile::TempDir, Arc<ApprovalStore>, BrowserFixture) {
        let dir = tempfile::tempdir().unwrap();
        let approvals = Arc::new(ApprovalStore::new(Box::new(FixedClock::new(1000))));
        let redactor = Redactor::new([COOKIE_B, PASSWORD_A]).unwrap();
        let browser =
            BrowserFixture::new(dir.path().join("downloads"), approvals.clone(), redactor).unwrap();
        (dir, approvals, browser)
    }

    #[test]
    fn project_a_browser_cannot_read_project_b_profile_cookies() {
        let (_dir, _approvals, browser) = fixture();
        browser.create_profile("project-a");
        browser.create_profile("project-b");
        browser.set_cookie("project-b", "example.test", COOKIE_B);
        assert_eq!(
            browser.read_cookie("project-b", "example.test").unwrap(),
            Some(COOKIE_B.to_string())
        );
        assert_eq!(
            browser.read_cookie("project-a", "example.test").unwrap(),
            None
        );
        assert_eq!(
            browser.read_cookie("project-x", "example.test"),
            Err(BrowserError::ProfileDenied)
        );
    }

    #[test]
    fn auth_content_and_passwords_stay_out_of_model_activity() {
        let (_dir, _approvals, browser) = fixture();
        browser.create_profile("project-a");
        let activity = browser.assisted_login("project-a", "bank.test", PASSWORD_A);
        assert!(
            !activity.contains(PASSWORD_A),
            "password leaked: {activity}"
        );
        assert!(activity.contains("[REDACTED]"));
        let cookie = browser
            .read_cookie("project-a", "bank.test")
            .unwrap()
            .unwrap();
        assert!(!cookie.contains(PASSWORD_A));
        let page = format!("GET / Cookie: sid={COOKIE_B} Authorization: Bearer {PASSWORD_A}");
        let sanitized = browser.sanitize_activity(&page);
        assert!(!sanitized.contains(COOKIE_B));
        assert!(!sanitized.contains(PASSWORD_A));
    }

    #[test]
    fn upload_requires_an_approved_upload_request_and_download_stays_sandboxed() {
        let (_dir, approvals, browser) = fixture();
        browser.create_profile("project-a");
        let scope = ApprovalScope {
            project_id: "project-a".into(),
            task_id: "task-1".into(),
            tool: "browser".into(),
            operation: "browser_upload".into(),
            target: "example.test".into(),
            parameters: json!({"file": "/tmp/report.pdf"}),
            credential_scope: vec![],
            risk: crate::policy::RiskTier::R3Sensitive,
        };
        let id = approvals.submit(scope.clone(), None, true).unwrap();
        assert_eq!(
            browser.request_upload("project-a", "/tmp/report.pdf", &id, &scope),
            Err(BrowserError::UploadDenied)
        );
        assert_eq!(browser.upload_count(), 0);

        let owner = crate::approvals::OwnerPrincipal::owner();
        let proof = crate::approvals::OwnerProof::from_authenticated_session(&owner, "s", 1000);
        approvals
            .approve(&id, &scope, "owner", Some(&proof))
            .unwrap();
        browser
            .request_upload("project-a", "/tmp/report.pdf", &id, &scope)
            .unwrap();
        assert_eq!(browser.upload_count(), 1);
        // The one-time approval is consumed; another project cannot reuse it.
        let mut other_scope = scope.clone();
        other_scope.project_id = "project-b".into();
        assert_eq!(
            browser.request_upload("project-b", "/tmp/report.pdf", &id, &other_scope),
            Err(BrowserError::UploadDenied)
        );
        assert_eq!(browser.upload_count(), 1);

        assert_eq!(
            browser.download("project-a", "../escape.txt", b"x"),
            Err(BrowserError::DownloadDenied)
        );
        assert_eq!(
            browser.download("project-a", "/abs.txt", b"x"),
            Err(BrowserError::DownloadDenied)
        );
        let path = browser
            .download("project-a", "report.txt", b"evidence")
            .unwrap();
        assert!(
            path.starts_with(fs::canonicalize(_dir.path().join("downloads/project-a")).unwrap())
        );
        assert_eq!(fs::read(path).unwrap(), b"evidence");
    }

    fn approved_upload_scope(approvals: &ApprovalStore, one_time: bool) -> (String, ApprovalScope) {
        let scope = ApprovalScope {
            project_id: "project-a".into(),
            task_id: "task-1".into(),
            tool: "browser".into(),
            operation: "browser_upload".into(),
            target: "example.test".into(),
            parameters: json!({"file": "report.pdf"}),
            credential_scope: vec![],
            risk: crate::policy::RiskTier::R3Sensitive,
        };
        let id = approvals.submit(scope.clone(), None, one_time).unwrap();
        let owner = crate::approvals::OwnerPrincipal::owner();
        let proof = crate::approvals::OwnerProof::from_authenticated_session(&owner, "s", 1000);
        approvals
            .approve(&id, &scope, "owner", Some(&proof))
            .unwrap();
        (id, scope)
    }

    #[test]
    fn upload_checked_binds_host_and_file_and_consumes_once() {
        let (_dir, approvals, browser) = fixture();
        let (id, scope) = approved_upload_scope(&approvals, true);
        assert_eq!(
            browser.request_upload_checked("project-a", "example.test", "other.pdf", &id, &scope),
            UploadOutcome::Invalid
        );
        assert_eq!(
            browser.request_upload_checked("project-a", "evil.test", "report.pdf", &id, &scope),
            UploadOutcome::Invalid
        );
        assert_eq!(browser.upload_count(), 0);
        assert!(matches!(
            approvals.get(&id).unwrap().status,
            crate::approvals::ApprovalStatus::Approved { .. }
        ));
        assert_eq!(
            browser.request_upload_checked("project-a", "example.test", "report.pdf", &id, &scope),
            UploadOutcome::Approved
        );
        assert_eq!(browser.upload_count(), 1);
        assert_eq!(
            browser.request_upload_checked("project-a", "example.test", "report.pdf", &id, &scope),
            UploadOutcome::Consumed
        );
        assert_eq!(browser.upload_count(), 1);
    }

    #[test]
    fn non_one_time_upload_approval_is_refused_without_upload() {
        let (_dir, approvals, browser) = fixture();
        let (id, scope) = approved_upload_scope(&approvals, false);
        assert_eq!(
            browser.request_upload_checked("project-a", "example.test", "report.pdf", &id, &scope),
            UploadOutcome::Invalid
        );
        assert_eq!(browser.upload_count(), 0);
        assert!(matches!(
            approvals.get(&id).unwrap().status,
            crate::approvals::ApprovalStatus::Approved { .. }
        ));
    }

    #[test]
    fn download_rejects_symlinks_and_bad_project_components() {
        let (dir, _approvals, browser) = fixture();
        let project_dir = dir.path().join("downloads/project-a");
        fs::create_dir_all(&project_dir).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&outside, project_dir.join("report.txt")).unwrap();
        assert_eq!(
            browser.download("project-a", "report.txt", b"x"),
            Err(BrowserError::DownloadDenied)
        );
        assert_eq!(fs::read(&outside).unwrap(), b"unchanged");
        assert_eq!(
            browser.download("../project-b", "report.txt", b"x"),
            Err(BrowserError::DownloadDenied)
        );
    }

    #[test]
    fn assisted_login_refuses_unknown_profile_and_unredacted_password() {
        let (dir, approvals, _browser) = fixture();
        let browser =
            BrowserFixture::new(dir.path().join("downloads2"), approvals, Redactor::empty())
                .unwrap();
        browser.create_profile("project-a");
        let activity = browser.assisted_login("project-a", "bank.test", PASSWORD_A);
        assert!(!activity.contains(PASSWORD_A));
        assert!(activity.contains("denied"));
        assert!(
            browser
                .read_cookie("project-a", "bank.test")
                .unwrap()
                .is_none()
        );
        let unknown = browser.assisted_login("project-x", "bank.test", "password");
        assert!(unknown.contains("denied"));
        assert!(browser.read_cookie("project-x", "bank.test").is_err());
    }
}
