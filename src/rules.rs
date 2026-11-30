mod body;
mod comments;
mod file;
mod line;
#[cfg(test)]
mod tests;

use serde::Serialize;

pub use file::FILE_RULES;
pub use line::LINE_RULES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub code: String,
    pub fix: &'static str,
}

pub fn scan_source(file: &str, src: &str, all: &[(String, String)]) -> Vec<Finding> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = line::scan(file, &lines);
    out.extend(file::scan(file, src, &lines, all));
    out
}
