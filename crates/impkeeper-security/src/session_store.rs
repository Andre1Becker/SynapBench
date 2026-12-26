//! Durable paired-device sessions (ADR 0172). One dedicated mode-0600 SQLite
//! file keeps one row per paired device, keyed by the lowercase hex SHA-256
//! hash of the session token; raw session tokens never reach the file. A
//! session stays valid until it is revoked or unused for
//! [`SESSION_IDLE_TTL_SECONDS`].

use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// A paired session ends when it was not used for this long.
pub const SESSION_IDLE_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Columns of the session table in schema order.
const COLUMNS: [&str; 9] = [
    "token_hash",
    "session_id",
    "device_id",
    "device_name",
    "role",
    "created_at",
    "expires_at",
    "revoked",
    "allowed_projects",
];

const SCHEMA: &str = "BEGIN IMMEDIATE;
    CREATE TABLE IF NOT EXISTS device_sessions (
        token_hash TEXT PRIMARY KEY,
        session_id TEXT NOT NULL UNIQUE,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
        allowed_projects TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS used_enrollment_tokens (
        token_hash TEXT PRIMARY KEY
    ) STRICT;
    COMMIT;";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionStoreError {
    #[error("session store schema")]
    Schema,
    #[error("session store failed")]
    Failed,
}

/// One stored paired device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub token_hash: String,
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    /// `owner` or `member`.
    pub role: String,
    pub created_at: i64,
    /// Last use plus [`SESSION_IDLE_TTL_SECONDS`].
    pub expires_at: i64,
    pub revoked: bool,
    pub allowed_projects: Vec<String>,
}

/// Lowercase hex SHA-256 of a raw token.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub struct SessionStore {
    conn: Mutex<Connection>,
}

impl SessionStore {
    /// Open or create the store (mode 0600, regular non-symlink file) and fail
    /// closed on a drifted schema.
    pub fn open(path: &Path) -> Result<Self, SessionStoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => return Err(SessionStoreError::Failed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                    .map_err(|_| SessionStoreError::Failed)?;
            }
            Err(_) => return Err(SessionStoreError::Failed),
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn =
            Connection::open_with_flags(path, flags).map_err(|_| SessionStoreError::Failed)?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|_| SessionStoreError::Failed)?;
        let tables: i64 = conn
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))
            .map_err(|_| SessionStoreError::Failed)?;
        if tables == 0 {
            conn.execute_batch(SCHEMA)
                .map_err(|_| SessionStoreError::Failed)?;
        }
        validate_schema(&conn)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Volatile store for fixture and test servers without a database file.
    pub fn in_memory() -> Result<Self, SessionStoreError> {
        let conn = Connection::open_in_memory().map_err(|_| SessionStoreError::Failed)?;
        conn.execute_batch(SCHEMA)
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    #[cfg(test)]
    pub(crate) fn execute_for_test(&self, sql: &str) {
        self.conn().execute_batch(sql).expect("test sql");
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("session store lock")
    }

    /// Store a new pairing and mark its one-time token consumed, atomically.
    pub fn insert_paired(
        &self,
        record: &SessionRecord,
        enrollment_token: &str,
    ) -> Result<(), SessionStoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|_| SessionStoreError::Failed)?;
        insert_row(&tx, record)?;
        tx.execute(
            // A token that already paired a device fails the whole insert.
            "INSERT INTO used_enrollment_tokens VALUES (?1)",
            params![token_hash(enrollment_token)],
        )
        .map_err(|_| SessionStoreError::Failed)?;
        tx.commit().map_err(|_| SessionStoreError::Failed)
    }

    pub fn insert(&self, record: &SessionRecord) -> Result<(), SessionStoreError> {
        insert_row(&self.conn(), record)
    }

    pub fn by_token_hash(&self, hash: &str) -> Result<Option<SessionRecord>, SessionStoreError> {
        self.one("token_hash", hash)
    }

    pub fn by_id(&self, session_id: &str) -> Result<Option<SessionRecord>, SessionStoreError> {
        self.one("session_id", session_id)
    }

    fn one(&self, column: &str, value: &str) -> Result<Option<SessionRecord>, SessionStoreError> {
        self.conn()
            .query_row(
                &format!("SELECT * FROM device_sessions WHERE {column} = ?1"),
                params![value],
                record_from_row,
            )
            .optional()
            .map_err(|_| SessionStoreError::Failed)
    }

    /// Every stored device, oldest first.
    pub fn list(&self) -> Result<Vec<SessionRecord>, SessionStoreError> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT * FROM device_sessions ORDER BY created_at, rowid")
            .map_err(|_| SessionStoreError::Failed)?;
        let rows = statement
            .query_map([], record_from_row)
            .map_err(|_| SessionStoreError::Failed)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| SessionStoreError::Failed)
    }

    /// Move the idle expiry of an unrevoked session forward; `false` when the
    /// session is revoked or unknown.
    pub fn touch(&self, session_id: &str, expires_at: i64) -> Result<bool, SessionStoreError> {
        let changed = self
            .conn()
            .execute(
                "UPDATE device_sessions SET expires_at = max(expires_at, ?2)
                 WHERE session_id = ?1 AND revoked = 0",
                params![session_id, expires_at],
            )
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(changed == 1)
    }

    /// Revoke one device; `false` when the session id is unknown.
    pub fn revoke(&self, session_id: &str) -> Result<bool, SessionStoreError> {
        let changed = self
            .conn()
            .execute(
                "UPDATE device_sessions SET revoked = 1 WHERE session_id = ?1",
                params![session_id],
            )
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(changed == 1)
    }

    /// Revoke every unrevoked device; returns how many were revoked.
    pub fn revoke_all(&self) -> Result<u64, SessionStoreError> {
        let changed = self
            .conn()
            .execute(
                "UPDATE device_sessions SET revoked = 1 WHERE revoked = 0",
                [],
            )
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(changed as u64)
    }

    /// Next unused numeric suffix for `session-N` / `device-N`.
    pub fn next_sequence(&self) -> Result<u64, SessionStoreError> {
        let max: i64 = self
            .conn()
            .query_row(
                // The highest issued suffix, not the row count: a failed
                // insert leaves a gap.
                "SELECT COALESCE(MAX(CAST(substr(session_id, 9) AS INTEGER)), 0)
                 FROM device_sessions",
                [],
                |row| row.get(0),
            )
            .map_err(|_| SessionStoreError::Failed)?;
        Ok(u64::try_from(max).unwrap_or(0) + 1)
    }

    pub fn enrollment_token_used(&self, token: &str) -> Result<bool, SessionStoreError> {
        self.conn()
            .query_row(
                "SELECT 1 FROM used_enrollment_tokens WHERE token_hash = ?1",
                params![token_hash(token)],
                |_| Ok(()),
            )
            .optional()
            .map(|row| row.is_some())
            .map_err(|_| SessionStoreError::Failed)
    }
}

fn insert_row(conn: &Connection, record: &SessionRecord) -> Result<(), SessionStoreError> {
    let projects =
        serde_json::to_string(&record.allowed_projects).map_err(|_| SessionStoreError::Failed)?;
    conn.execute(
        "INSERT INTO device_sessions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            record.token_hash,
            record.session_id,
            record.device_id,
            record.device_name,
            record.role,
            record.created_at,
            record.expires_at,
            i64::from(record.revoked),
            projects
        ],
    )
    .map_err(|_| SessionStoreError::Failed)?;
    Ok(())
}

fn record_from_row(row: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    let projects: String = row.get(8)?;
    Ok(SessionRecord {
        token_hash: row.get(0)?,
        session_id: row.get(1)?,
        device_id: row.get(2)?,
        device_name: row.get(3)?,
        role: row.get(4)?,
        created_at: row.get(5)?,
        expires_at: row.get(6)?,
        revoked: row.get::<_, i64>(7)? != 0,
        // An unreadable list grants no project (fail closed).
        allowed_projects: serde_json::from_str(&projects).unwrap_or_default(),
    })
}

fn validate_schema(conn: &Connection) -> Result<(), SessionStoreError> {
    let columns = |table: &str| -> Result<Vec<String>, SessionStoreError> {
        let mut statement = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|_| SessionStoreError::Schema)?;
        statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| SessionStoreError::Schema)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| SessionStoreError::Schema)
    };
    if columns("device_sessions")? != COLUMNS
        || columns("used_enrollment_tokens")? != ["token_hash"]
    {
        return Err(SessionStoreError::Schema);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(token: &str, id: &str) -> SessionRecord {
        SessionRecord {
            token_hash: token_hash(token),
            session_id: id.into(),
            device_id: "device-1".into(),
            device_name: "laptop".into(),
            role: "owner".into(),
            created_at: 10,
            expires_at: 100,
            revoked: false,
            allowed_projects: vec!["project-a".into()],
        }
    }

    #[test]
    fn sessions_and_revocation_survive_reopening_and_only_hashes_are_stored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sessions.sqlite");
        let store = SessionStore::open(&path).expect("open");
        store
            .insert_paired(
                &record("tok-raw-secret-value", "session-1"),
                "enroll-raw-value",
            )
            .expect("insert");
        assert!(store.touch("session-1", 500).expect("touch"));
        drop(store);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let bytes = std::fs::read(&path).unwrap();
        for secret in ["tok-raw-secret-value", "enroll-raw-value"] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        }

        let store = SessionStore::open(&path).expect("reopen");
        let found = store
            .by_token_hash(&token_hash("tok-raw-secret-value"))
            .expect("lookup")
            .expect("row");
        assert_eq!(found.expires_at, 500);
        assert_eq!(found.allowed_projects, ["project-a"]);
        assert!(store.enrollment_token_used("enroll-raw-value").unwrap());
        assert!(!store.enrollment_token_used("other").unwrap());
        assert_eq!(store.next_sequence().unwrap(), 2);
        // A used token cannot pair a second device.
        assert!(
            store
                .insert_paired(&record("other-tok", "session-7"), "enroll-raw-value")
                .is_err()
        );
        assert!(store.by_id("session-7").unwrap().is_none());
        store.insert(&record("third-tok", "session-5")).unwrap();
        assert_eq!(store.next_sequence().unwrap(), 6);
        store.execute_for_test("DELETE FROM device_sessions WHERE session_id = 'session-5'");
        assert!(store.revoke("session-1").expect("revoke"));
        assert!(!store.revoke("session-9").expect("unknown"));
        // A revoked session is never extended.
        assert!(!store.touch("session-1", 900).expect("touch revoked"));
        drop(store);
        let store = SessionStore::open(&path).expect("reopen again");
        let found = store.by_id("session-1").unwrap().unwrap();
        assert!(found.revoked);
        assert_eq!(found.expires_at, 500);
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn symlinks_and_foreign_schemas_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.sqlite");
        SessionStore::open(&real).expect("open");
        let link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert_eq!(
            SessionStore::open(&link).err(),
            Some(SessionStoreError::Failed)
        );
        let foreign = dir.path().join("foreign.sqlite");
        Connection::open(&foreign)
            .unwrap()
            .execute_batch("CREATE TABLE other (a TEXT);")
            .unwrap();
        assert_eq!(
            SessionStore::open(&foreign).err(),
            Some(SessionStoreError::Schema)
        );
    }
}
