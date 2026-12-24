//! Safe, parameterized SQLite workspace and investigation history store.
//! Uses the installed system `libsqlite3` with RAII handles and bound parameters.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::ptr;

use thiserror::Error;
use viewpoint_core::InvestigationReport;

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

enum Sqlite3 {}
enum Sqlite3Stmt {}

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<
            extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_char,
        n: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const c_char;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, col: c_int) -> i64;
}

const SQLITE_TRANSIENT: isize = -1;

/// Errors returned by the SQLite workspace store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid path or string (contains NUL byte)")]
    NulByte,
    #[error("SQLite error: {0}")]
    Sqlite(String),
}

/// Summary row of a stored past investigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: i64,
    pub root_name: String,
    pub root_sha256: String,
    pub mode: String,
    pub format_label: String,
    pub size_bytes: i64,
    pub artifacts_count: i64,
    pub findings_count: i64,
    pub finished_at: String,
}

/// RAII wrapper around a `sqlite3` database connection.
pub struct WorkspaceStore {
    db: *mut Sqlite3,
}

impl Drop for WorkspaceStore {
    fn drop(&mut self) {
        if !self.db.is_null() {
            // SAFETY: `self.db` is a live handle opened by `sqlite3_open_v2`.
            unsafe {
                let _ = sqlite3_close(self.db);
            }
            self.db = ptr::null_mut();
        }
    }
}

struct StmtGuard(*mut Sqlite3Stmt);

impl Drop for StmtGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was created by `sqlite3_prepare_v2`.
            unsafe {
                let _ = sqlite3_finalize(self.0);
            }
        }
    }
}

impl WorkspaceStore {
    /// Open or create a SQLite workspace database at `path` and initialize its schema.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let path_str = path.to_str().ok_or(StoreError::NulByte)?;
        let c_path = CString::new(path_str).map_err(|_| StoreError::NulByte)?;
        let mut db: *mut Sqlite3 = ptr::null_mut();
        // SAFETY: `c_path` is a valid NUL-terminated string and `db` is a valid out-pointer.
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut db,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        let store = Self { db };
        if rc != SQLITE_OK {
            return Err(StoreError::Sqlite(store.last_error()));
        }
        store.init_schema()?;
        Ok(store)
    }

    fn last_error(&self) -> String {
        if self.db.is_null() {
            return "null sqlite handle".to_string();
        }
        // SAFETY: `self.db` is non-null and `sqlite3_errmsg` returns a valid C string.
        unsafe {
            let p = sqlite3_errmsg(self.db);
            if p.is_null() {
                "unknown sqlite error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        }
    }

    fn exec(&self, sql: &str) -> Result<(), StoreError> {
        let c_sql = CString::new(sql).map_err(|_| StoreError::NulByte)?;
        let mut errmsg: *mut c_char = ptr::null_mut();
        // SAFETY: `self.db` is live and `c_sql` is NUL-terminated static DDL.
        let rc =
            unsafe { sqlite3_exec(self.db, c_sql.as_ptr(), None, ptr::null_mut(), &mut errmsg) };
        if !errmsg.is_null() {
            // SAFETY: SQLite allocated `errmsg` via sqlite3_malloc and expects `sqlite3_free`.
            let msg = unsafe {
                let s = CStr::from_ptr(errmsg).to_string_lossy().into_owned();
                sqlite3_free(errmsg.cast());
                s
            };
            if rc != SQLITE_OK {
                return Err(StoreError::Sqlite(msg));
            }
        }
        if rc != SQLITE_OK {
            return Err(StoreError::Sqlite(self.last_error()));
        }
        Ok(())
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.exec(
            "CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_name TEXT NOT NULL,
                root_path TEXT,
                root_sha256 TEXT NOT NULL,
                mode TEXT NOT NULL,
                format_label TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                artifacts_count INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                finished_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )
    }

    /// Record an investigation in history using parameterized binds.
    pub fn record(&self, report: &InvestigationReport) -> Result<i64, StoreError> {
        let sql = "INSERT INTO investigations
            (root_name, root_path, root_sha256, mode, format_label, size_bytes, artifacts_count, findings_count, finished_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
        let c_sql = CString::new(sql).map_err(|_| StoreError::NulByte)?;
        let mut raw_stmt: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `self.db` is valid and `c_sql` is NUL-terminated.
        let rc = unsafe {
            sqlite3_prepare_v2(self.db, c_sql.as_ptr(), -1, &mut raw_stmt, ptr::null_mut())
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            return Err(StoreError::Sqlite(self.last_error()));
        }
        let stmt = StmtGuard(raw_stmt);

        let root = report.artifacts.first();
        let sha = root.map_or("", |r| r.hashes.sha256.as_str());
        let label = root.map_or("unknown", |r| r.identification.primary.label.as_str());
        let size = root.map_or(0i64, |r| r.size as i64);
        let path_val = report.root_path.as_deref().unwrap_or("");
        let mode_s = report.mode.to_string();

        bind_text(stmt.0, 1, &report.root_name)?;
        bind_text(stmt.0, 2, path_val)?;
        bind_text(stmt.0, 3, sha)?;
        bind_text(stmt.0, 4, &mode_s)?;
        bind_text(stmt.0, 5, label)?;
        // SAFETY: valid prepared statement and integer binds.
        unsafe {
            sqlite3_bind_int64(stmt.0, 6, size);
            sqlite3_bind_int64(stmt.0, 7, report.artifacts.len() as i64);
            sqlite3_bind_int64(stmt.0, 8, report.findings.len() as i64);
        }
        bind_text(stmt.0, 9, &report.finished_at)?;

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step_rc = unsafe { sqlite3_step(stmt.0) };
        if step_rc != SQLITE_DONE {
            return Err(StoreError::Sqlite(self.last_error()));
        }
        Ok(0)
    }

    /// List the most recent investigations (bounded by `limit`).
    pub fn list_recent(&self, limit: usize) -> Result<Vec<HistoryEntry>, StoreError> {
        let sql = "SELECT id, root_name, root_sha256, mode, format_label, size_bytes, artifacts_count, findings_count, finished_at
                   FROM investigations ORDER BY id DESC LIMIT ?1";
        let c_sql = CString::new(sql).map_err(|_| StoreError::NulByte)?;
        let mut raw_stmt: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `self.db` is valid and `c_sql` is NUL-terminated.
        let rc = unsafe {
            sqlite3_prepare_v2(self.db, c_sql.as_ptr(), -1, &mut raw_stmt, ptr::null_mut())
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            return Err(StoreError::Sqlite(self.last_error()));
        }
        let stmt = StmtGuard(raw_stmt);
        // SAFETY: `stmt.0` is valid.
        unsafe {
            sqlite3_bind_int64(stmt.0, 1, limit.min(200) as i64);
        }

        let mut rows = Vec::new();
        loop {
            // SAFETY: `stmt.0` is valid.
            let step = unsafe { sqlite3_step(stmt.0) };
            if step == SQLITE_DONE {
                break;
            }
            if step != SQLITE_ROW {
                return Err(StoreError::Sqlite(self.last_error()));
            }
            // SAFETY: current row matches the 9 SELECT columns.
            rows.push(unsafe {
                HistoryEntry {
                    id: sqlite3_column_int64(stmt.0, 0),
                    root_name: col_text(stmt.0, 1),
                    root_sha256: col_text(stmt.0, 2),
                    mode: col_text(stmt.0, 3),
                    format_label: col_text(stmt.0, 4),
                    size_bytes: sqlite3_column_int64(stmt.0, 5),
                    artifacts_count: sqlite3_column_int64(stmt.0, 6),
                    findings_count: sqlite3_column_int64(stmt.0, 7),
                    finished_at: col_text(stmt.0, 8),
                }
            });
        }
        Ok(rows)
    }

    /// Detect if a previously investigated file path changed its SHA-256 hash.
    pub fn check_changed(&self, root_name: &str, current_sha256: &str) -> Result<bool, StoreError> {
        let sql =
            "SELECT root_sha256 FROM investigations WHERE root_name = ?1 ORDER BY id DESC LIMIT 1";
        let c_sql = CString::new(sql).map_err(|_| StoreError::NulByte)?;
        let mut raw_stmt: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `self.db` is valid and `c_sql` is NUL-terminated.
        let rc = unsafe {
            sqlite3_prepare_v2(self.db, c_sql.as_ptr(), -1, &mut raw_stmt, ptr::null_mut())
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            return Err(StoreError::Sqlite(self.last_error()));
        }
        let stmt = StmtGuard(raw_stmt);
        bind_text(stmt.0, 1, root_name)?;
        // SAFETY: `stmt.0` is prepared and bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step == SQLITE_ROW {
            // SAFETY: column 0 is TEXT.
            let prev = unsafe { col_text(stmt.0, 0) };
            Ok(prev != current_sha256)
        } else {
            Ok(false)
        }
    }
}

fn bind_text(stmt: *mut Sqlite3Stmt, idx: c_int, val: &str) -> Result<(), StoreError> {
    let c = CString::new(val).map_err(|_| StoreError::NulByte)?;
    // SAFETY: `stmt` is prepared and `SQLITE_TRANSIENT` copies bytes immediately.
    let rc = unsafe { sqlite3_bind_text(stmt, idx, c.as_ptr(), -1, SQLITE_TRANSIENT) };
    if rc != SQLITE_OK {
        return Err(StoreError::Sqlite(format!("bind failed at index {idx}")));
    }
    Ok(())
}

unsafe fn col_text(stmt: *mut Sqlite3Stmt, col: c_int) -> String {
    // SAFETY: caller ensures `stmt` is positioned at a valid `SQLITE_ROW`.
    let p = unsafe { sqlite3_column_text(stmt, col) };
    if p.is_null() {
        String::new()
    } else {
        // SAFETY: SQLite guarantees NUL-terminated UTF-8 from `sqlite3_column_text`.
        unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{AnalyzerRegistry, Engine, InvestigationMode};

    #[test]
    fn records_lists_and_detects_hash_change() {
        let path =
            std::env::temp_dir().join(format!("viewpoint_store_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = WorkspaceStore::open(&path).expect("open sqlite");
        let engine = Engine::new(AnalyzerRegistry::new());
        let r1 = engine.investigate_bytes(
            "evidence.bin",
            None,
            b"original bytes".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        store.record(&r1).expect("record r1");
        let recent = store.list_recent(10).expect("list");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].root_name, "evidence.bin");

        let changed = store
            .check_changed("evidence.bin", "0000deadbeef")
            .expect("check");
        assert!(changed);
        let same = store
            .check_changed("evidence.bin", &r1.artifacts[0].hashes.sha256)
            .expect("check same");
        assert!(!same);

        let _ = std::fs::remove_file(&path);
    }
}
