use vulncore::inventory::{dedup, parse_reg_export, SoftwareEntry};
use vulncore::risk::RiskLevel;
use vulncore::version::VersionRange;
use vulncore::vuln::{correlate_all, CveRecord, MatchStatus};

fn cve_db() -> Vec<CveRecord> {
    vec![CveRecord {
        id: "CVE-2026-9999".into(),
        vendor: "example".into(),
        product: "app".into(),
        affected: vec![">=1.0,<2.0".into()],
        cpe: None,
        cvss: Some(7.5),
        kev: false,
        fixed_version: Some("2.0.0".into()),
        references: vec![],
        source: "NVD".into(),
    }]
}

#[test]
fn end_to_end_registry_to_finding() {
    let reg =
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App]\n\
               \"DisplayName\"=\"App\"\n\"DisplayVersion\"=\"1.4\"\n\"Publisher\"=\"Example\"\n";
    let inventory = dedup(parse_reg_export(reg));
    let findings = correlate_all(&inventory, &cve_db());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, MatchStatus::ConfirmedMatch);
    assert_eq!(findings[0].risk.level, RiskLevel::High);
    assert_eq!(findings[0].fixed_version.as_deref(), Some("2.0.0"));
}

#[test]
fn vulnerable_dependency_flagged_by_exact_pin_only() {
    let mut dep = SoftwareEntry::new("app", "1.4", "requirements-txt");
    dep.publisher = "Example".into();
    let range_dep = SoftwareEntry::new("app", ">=1.0,<2.0", "requirements-txt");
    let findings = correlate_all(&[dep, range_dep], &cve_db());
    // Exact pin confirms; the range spec is unparseable as an installed version -> NEEDS VERIFICATION.
    assert!(findings
        .iter()
        .any(|f| f.status == MatchStatus::ConfirmedMatch));
    assert!(findings
        .iter()
        .any(|f| f.status == MatchStatus::NeedsVerification));
}

#[test]
fn range_helper() {
    let r = VersionRange::parse(">=1.0,<1.5,!=1.4").unwrap();
    assert!(r.contains(&vulncore::version::Version::parse("1.3").unwrap()));
    assert!(!r.contains(&vulncore::version::Version::parse("1.4").unwrap()));
}
