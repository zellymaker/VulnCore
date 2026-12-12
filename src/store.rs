//! SQLite persistence via SQLx (parameterised queries only).
use crate::integrity::{Baseline, Change, ChangeKind};
use crate::report::ScanReport;
use crate::vuln::CveRecord;
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::collections::BTreeSet;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("corrupt stored data: {0}")]
    Parse(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS software (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL, publisher TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '', architecture TEXT NOT NULL DEFAULT '',
    install_location TEXT NOT NULL DEFAULT '', install_date TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL, product_id TEXT NOT NULL DEFAULT '',
    detection_confidence REAL NOT NULL DEFAULT 1.0,
    UNIQUE(name, publisher, version, architecture)
);
CREATE TABLE IF NOT EXISTS cves (
    id TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT '', product TEXT NOT NULL,
    affected_json TEXT NOT NULL DEFAULT '[]', cpe TEXT,
    cvss REAL, kev INTEGER NOT NULL DEFAULT 0, fixed_version TEXT,
    references_json TEXT NOT NULL DEFAULT '[]', source TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY(id, vendor, product)
);
CREATE INDEX IF NOT EXISTS idx_cves_product ON cves(product);
CREATE INDEX IF NOT EXISTS idx_cves_vendor_product ON cves(vendor, product);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL DEFAULT (datetime('now')),
    intelligence_source TEXT NOT NULL,
    inventory_count INTEGER NOT NULL, finding_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id),
    cve_id TEXT NOT NULL, software TEXT NOT NULL, installed_version TEXT NOT NULL,
    status TEXT NOT NULL, risk_level TEXT NOT NULL, risk_score REAL NOT NULL,
    fixed_version TEXT, patch_available INTEGER NOT NULL,
    source TEXT NOT NULL, explanation TEXT NOT NULL, recommendation TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_risk ON findings(risk_level);
CREATE TABLE IF NOT EXISTS audit_results (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    check_name TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, recommendation TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS baselines (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS baseline_files (
    baseline_id INTEGER NOT NULL REFERENCES baselines(id),
    path TEXT NOT NULL, sha256 TEXT NOT NULL,
    PRIMARY KEY(baseline_id, path)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#;

pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn open(path: &str) -> StoreResult<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    /// In-memory store for tests (single connection so the DB persists).
    pub async fn open_memory() -> StoreResult<Self> {
        let opts = SqliteConnectOptions::new().filename(":memory:");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> StoreResult<()> {
        sqlx::raw_sql(SCHEMA).execute(&self.pool).await?;
        sqlx::query("INSERT OR IGNORE INTO schema_version VALUES (1)")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn upsert_cves(&self, cves: &[CveRecord]) -> StoreResult<usize> {
        let mut tx = self.pool.begin().await?;
        for c in cves {
            sqlx::query(
                "INSERT INTO cves (id, vendor, product, affected_json, cpe, cvss, kev, fixed_version, references_json, source, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(id, vendor, product) DO UPDATE SET vendor=excluded.vendor, product=excluded.product,
                   affected_json=excluded.affected_json, cpe=excluded.cpe, cvss=excluded.cvss,
                   kev=excluded.kev, fixed_version=excluded.fixed_version,
                   references_json=excluded.references_json, source=excluded.source, updated_at=datetime('now')",
            )
            .bind(&c.id)
            .bind(&c.vendor)
            .bind(&c.product)
            .bind(serde_json::to_string(&c.affected).unwrap_or_else(|_| "[]".into()))
            .bind(&c.cpe)
            .bind(c.cvss)
            .bind(c.kev as i64)
            .bind(&c.fixed_version)
            .bind(serde_json::to_string(&c.references).unwrap_or_else(|_| "[]".into()))
            .bind(&c.source)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(cves.len())
    }

    pub async fn load_cves(&self) -> StoreResult<Vec<CveRecord>> {
        let rows = sqlx::query("SELECT * FROM cves ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        // Corrupt JSON in the DB is an error, never silently empty data
        // (which would make affected software look clean).
        rows.iter()
            .map(|r| {
                let bad = |what: &str, e: serde_json::Error| {
                    StoreError::Parse(format!("cve {:?} {what}: {e}", r.get::<String, _>("id")))
                };
                Ok(CveRecord {
                    id: r.get("id"),
                    vendor: r.get("vendor"),
                    product: r.get("product"),
                    affected: serde_json::from_str(&r.get::<String, _>("affected_json"))
                        .map_err(|e| bad("affected_json", e))?,
                    cpe: r.get("cpe"),
                    cvss: r.get("cvss"),
                    kev: r.get::<i64, _>("kev") != 0,
                    fixed_version: r.get("fixed_version"),
                    references: serde_json::from_str(&r.get::<String, _>("references_json"))
                        .map_err(|e| bad("references_json", e))?,
                    source: r.get("source"),
                })
            })
            .collect()
    }

    pub async fn save_scan(&self, report: &ScanReport) -> StoreResult<i64> {
        let mut tx = self.pool.begin().await?;
        for e in &report.inventory {
            sqlx::query(
                "INSERT INTO software (name, publisher, version, architecture, install_location, install_date, source, product_id, detection_confidence)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(name, publisher, version, architecture) DO UPDATE SET
                   install_location=excluded.install_location, install_date=excluded.install_date,
                   source=excluded.source, product_id=excluded.product_id, detection_confidence=excluded.detection_confidence",
            )
            .bind(&e.name)
            .bind(&e.publisher)
            .bind(&e.version)
            .bind(&e.architecture)
            .bind(&e.install_location)
            .bind(&e.install_date)
            .bind(&e.source)
            .bind(&e.product_id)
            .bind(e.detection_confidence)
            .execute(&mut *tx)
            .await?;
        }
        let insert = sqlx::query(
            "INSERT INTO scans (intelligence_source, inventory_count, finding_count) VALUES (?, ?, ?)",
        )
        .bind(&report.intelligence_source)
        .bind(report.inventory_count as i64)
        .bind(report.finding_count as i64)
        .execute(&mut *tx)
        .await?;
        let scan_id: i64 = insert.last_insert_rowid();
        for f in &report.findings {
            sqlx::query(
                "INSERT INTO findings (scan_id, cve_id, software, installed_version, status, risk_level, risk_score, fixed_version, patch_available, source, explanation, recommendation)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(scan_id)
            .bind(&f.cve_id)
            .bind(&f.software)
            .bind(&f.installed_version)
            .bind(f.status.to_string())
            .bind(f.risk.level.to_string())
            .bind(f.risk.score)
            .bind(&f.fixed_version)
            .bind(f.patch_available as i64)
            .bind(&f.source)
            .bind(&f.explanation)
            .bind(&f.recommendation)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(scan_id)
    }

    /// Retention: keep only the newest `keep` scans (and their findings),
    /// so the database cannot grow without bound (CWE-400).
    pub async fn prune_old_scans(&self, keep: i64) -> StoreResult<u64> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM findings WHERE scan_id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
        )
        .bind(keep)
        .execute(&mut *tx)
        .await?;
        let deleted = sqlx::query(
            "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
        )
        .bind(keep)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected())
    }

    pub async fn list_scans(&self) -> StoreResult<Vec<serde_json::Value>> {
        let rows = sqlx::query("SELECT * FROM scans ORDER BY id DESC LIMIT 50")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get::<i64, _>("id"),
                    "started_at": r.get::<String, _>("started_at"),
                    "intelligence_source": r.get::<String, _>("intelligence_source"),
                    "inventory_count": r.get::<i64, _>("inventory_count"),
                    "finding_count": r.get::<i64, _>("finding_count"),
                })
            })
            .collect())
    }

    pub async fn latest_findings(&self, limit: i64) -> StoreResult<Vec<serde_json::Value>> {
        let rows = sqlx::query(
            "SELECT f.* FROM findings f JOIN scans s ON f.scan_id = s.id \
             WHERE s.id = (SELECT MAX(id) FROM scans) ORDER BY f.risk_score DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                json!({
                    "cve_id": r.get::<String, _>("cve_id"),
                    "software": r.get::<String, _>("software"),
                    "installed_version": r.get::<String, _>("installed_version"),
                    "status": r.get::<String, _>("status"),
                    "risk_level": r.get::<String, _>("risk_level"),
                    "risk_score": r.get::<f64, _>("risk_score"),
                    "fixed_version": r.get::<Option<String>, _>("fixed_version"),
                    "source": r.get::<String, _>("source"),
                    "recommendation": r.get::<String, _>("recommendation"),
                })
            })
            .collect())
    }

    pub async fn save_audit(
        &self,
        findings: &[crate::windows_audit::AuditFinding],
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        for f in findings {
            sqlx::query(
                "INSERT INTO audit_results (check_name, status, detail, recommendation) VALUES (?, ?, ?, ?)",
            )
            .bind(&f.check)
            .bind(format!("{:?}", f.status).to_uppercase())
            .bind(&f.detail)
            .bind(&f.recommendation)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> StoreResult<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_setting(&self, key: &str) -> StoreResult<Option<String>> {
        let row = sqlx::query("SELECT value FROM settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get("value")))
    }

    pub async fn save_baseline(&self, baseline: &Baseline) -> StoreResult<i64> {
        let mut tx = self.pool.begin().await?;
        let insert = sqlx::query("INSERT INTO baselines DEFAULT VALUES")
            .execute(&mut *tx)
            .await?;
        let id: i64 = insert.last_insert_rowid();
        for (path, hash) in baseline {
            sqlx::query("INSERT INTO baseline_files (baseline_id, path, sha256) VALUES (?, ?, ?)")
                .bind(id)
                .bind(path)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    pub async fn load_latest_baseline(&self) -> StoreResult<Option<Baseline>> {
        let latest: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM baselines")
            .fetch_one(&self.pool)
            .await?;
        let Some(id) = latest else { return Ok(None) };
        let rows = sqlx::query("SELECT path, sha256 FROM baseline_files WHERE baseline_id = ?")
            .bind(id)
            .fetch_all(&self.pool)
            .await?;
        Ok(Some(
            rows.iter()
                .map(|r| (r.get::<String, _>("path"), r.get::<String, _>("sha256")))
                .collect(),
        ))
    }

    /// Diff a stored baseline against a fresh snapshot (paths only; hashing is
    /// the integrity module's job).
    pub fn diff_baselines(old: &Baseline, new: &Baseline) -> Vec<Change> {
        let mut out = Vec::new();
        let paths: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        for p in paths {
            match (old.get(p), new.get(p)) {
                (Some(a), Some(b)) if a != b => out.push(Change {
                    path: p.clone(),
                    kind: ChangeKind::Modified,
                }),
                (Some(_), None) => out.push(Change {
                    path: p.clone(),
                    kind: ChangeKind::Removed,
                }),
                (None, Some(_)) => out.push(Change {
                    path: p.clone(),
                    kind: ChangeKind::Added,
                }),
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{RiskAssessment, RiskLevel};

    #[tokio::test]
    async fn empty_store_baseline_is_none() {
        let store = Store::open_memory().await.unwrap();
        assert!(store.load_latest_baseline().await.unwrap().is_none());
        assert!(store.load_cves().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn store_roundtrip_and_injection_safe() {
        let store = Store::open_memory().await.unwrap();
        let evil = "x'); DROP TABLE cves; --";
        store
            .upsert_cves(&[CveRecord {
                id: "CVE-2026-1".into(),
                vendor: "v".into(),
                product: evil.into(),
                affected: vec!["<2".into()],
                cpe: None,
                cvss: Some(5.0),
                kev: false,
                fixed_version: None,
                references: vec![],
                source: "TEST".into(),
            }])
            .await
            .unwrap();
        let loaded = store.load_cves().await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].product, evil); // stored verbatim, table intact
                                             // Same CVE id, different product: both variants survive (composite PK).
        store
            .upsert_cves(&[CveRecord {
                id: "CVE-2026-1".into(),
                vendor: "other".into(),
                product: "other-product".into(),
                affected: vec![],
                cpe: None,
                cvss: None,
                kev: false,
                fixed_version: None,
                references: vec![],
                source: "TEST".into(),
            }])
            .await
            .unwrap();
        assert_eq!(store.load_cves().await.unwrap().len(), 2);

        let report = ScanReport::new(
            "test",
            vec![crate::inventory::SoftwareEntry::new("app", "1.0", "test")],
            vec![crate::vuln::Finding {
                cve_id: "CVE-2026-1".into(),
                software: "app".into(),
                installed_version: "1.0".into(),
                status: crate::vuln::MatchStatus::ConfirmedMatch,
                risk: RiskAssessment {
                    level: RiskLevel::Medium,
                    score: 5.0,
                    explanation: "x".into(),
                },
                fixed_version: None,
                patch_available: false,
                source: "TEST".into(),
                explanation: "y".into(),
                recommendation: "upgrade".into(),
            }],
        );
        let scan_id = store.save_scan(&report).await.unwrap();
        assert!(scan_id > 0);
        assert_eq!(store.list_scans().await.unwrap().len(), 1);
        assert_eq!(store.latest_findings(10).await.unwrap().len(), 1);

        store.set_setting("theme", "dark").await.unwrap();
        assert_eq!(
            store.get_setting("theme").await.unwrap().as_deref(),
            Some("dark")
        );

        let base: Baseline = [("a.txt".into(), "h1".into())].into_iter().collect();
        store.save_baseline(&base).await.unwrap();
        let loaded = store.load_latest_baseline().await.unwrap().unwrap();
        assert_eq!(loaded, base);

        // Retention prune keeps only the newest scan.
        for _ in 0..2 {
            store.save_scan(&report).await.unwrap();
        }
        assert_eq!(store.list_scans().await.unwrap().len(), 3);
        store.prune_old_scans(1).await.unwrap();
        assert_eq!(store.list_scans().await.unwrap().len(), 1);
        assert_eq!(store.latest_findings(10).await.unwrap().len(), 1);
    }
}
