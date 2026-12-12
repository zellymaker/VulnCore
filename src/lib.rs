pub mod deps;
pub mod integrity;
pub mod intel;
pub mod inventory;
pub mod platform;
pub mod report;
pub mod risk;
pub mod store;
pub mod version;
pub mod vuln;
pub mod windows_audit;

pub use inventory::SoftwareEntry;
pub use vuln::{CveRecord, MatchStatus};
