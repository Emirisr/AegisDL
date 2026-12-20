pub mod defender;
pub mod filename_guard;
pub mod integrity;
pub mod magic_guard;
pub mod quarantine;
pub mod sanitizer;
pub mod url_guard;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Blocked URL: {0}")]
    BlockedUrl(String),
    #[error("Blocked filename or extension: {0}")]
    BlockedFilename(String),
    #[error("Blocked malicious or mismatched file content: {0}")]
    BlockedContent(String),
    #[error("Tool integrity check failed: {0}")]
    IntegrityFailure(String),
    #[error("Windows Defender rejected file: {0}")]
    DefenderRejected(String),
    #[error("Sanitization failed: {0}")]
    SanitizeFailed(String),
    #[error("Quarantine / filesystem safety violation: {0}")]
    QuarantineViolation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct GateCheck {
    pub gate: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityAudit {
    pub checks: Vec<GateCheck>,
    pub sha256: Option<String>,
}

impl SecurityAudit {
    pub fn record(&mut self, gate: &'static str, passed: bool, detail: impl Into<String>) {
        self.checks.push(GateCheck {
            gate,
            passed,
            detail: detail.into(),
        });
    }

    #[allow(dead_code)]
    pub fn all_passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }
}
