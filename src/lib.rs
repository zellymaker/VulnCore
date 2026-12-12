pub mod deps;
pub mod integrity;
pub mod inventory;
pub mod report;
pub mod risk;
pub mod version;
pub mod vuln;
pub mod windows_audit;

pub use inventory::SoftwareEntry;
pub use vuln::{CveRecord, MatchStatus};
