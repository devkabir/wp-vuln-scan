use super::comments::strip_comments;
use super::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

/// A rule that matches a single line.
pub struct LineRule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub pattern: &'static str,
    /// If this matches the same line, the finding is skipped (e.g. already escaped).
    pub unless: Option<&'static str>,
    pub fix: &'static str,
}

// Superglobals that carry user input.
const INPUT: &str = r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER\[\s*'(HTTP_|REQUEST_URI|QUERY_STRING))";

pub const LINE_RULES: &[LineRule] = &[
    LineRule {
        id: "sqli-input",
        title: "SQL injection (user input in query)",
        severity: Severity::Critical,
        pattern: r"\$wpdb->(query|get_results|get_row|get_var|get_col)\s*\(.*INPUT",
        unless: Some(r"->prepare\s*\("),
        fix: "use $wpdb->prepare() with placeholders",
    },
    LineRule {
        id: "sqli-concat",
        title: "SQL built with string concatenation",
        severity: Severity::High,
        pattern: r#"\$wpdb->(query|get_results|get_row|get_var|get_col)\s*\(\s*["'][^"']*(["']\s*\.\s*\$|\{?\$[a-zA-Z_])"#,
        unless: Some(r"->prepare\s*\(|\$wpdb->(prefix|posts|postmeta|users|usermeta|options|terms|term_taxonomy|term_relationships|comments|commentmeta)\b[^$]*$"),
        fix: "use $wpdb->prepare() instead of interpolating variables",
    },
    LineRule {
        id: "xss-echo",
        title: "Unescaped output of user input (XSS)",
        severity: Severity::High,
        pattern: r"\b(echo|print|printf)\b.*INPUT",
        unless: Some(r"\b(esc_html|esc_attr|esc_url|esc_textarea|esc_js|wp_kses\w*|intval|absint|sanitize_\w+)\s*\("),
        fix: "escape output with esc_html()/esc_attr()/esc_url()",
    },
    LineRule {
        id: "rce-input",
        title: "Code/command execution with user input",
        severity: Severity::Critical,
        pattern: r"\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function|call_user_func(_array)?)\s*\(.*INPUT",
        unless: None,
        fix: "never pass user input to code/command execution",
    },
    LineRule {
        id: "eval",
        title: "Use of eval()",
        severity: Severity::High,
        pattern: r"\beval\s*\(",
        unless: None,
        fix: "remove eval(); it is almost never needed",
    },
    LineRule {
        id: "shell-exec",
        title: "Shell command execution",
        severity: Severity::Medium,
        pattern: r"(^|[^>:\w$])(system|exec|shell_exec|passthru|popen|proc_open)\s*\(",
        unless: Some(r"curl_exec|->exec\s*\(|escapeshellarg"),
        fix: "avoid shell calls; if required, escape with escapeshellarg()",
    },
    LineRule {
        id: "unserialize-input",
        title: "unserialize() on user input (object injection)",
        severity: Severity::Critical,
        pattern: r"\b(unserialize|maybe_unserialize)\s*\(.*INPUT",
        unless: None,
        fix: "use json_decode() instead of unserialize()",
    },
    LineRule {
        id: "lfi",
        title: "File include with user input (LFI/RFI)",
        severity: Severity::Critical,
        pattern: r"\b(include|include_once|require|require_once)\b.*INPUT",
        unless: None,
        fix: "never build include paths from user input; use an allow-list",
    },
    LineRule {
        id: "file-op-input",
        title: "File operation with user input (path traversal)",
        severity: Severity::High,
        pattern: r"\b(file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|file|wp_delete_file)\s*\(.*INPUT",
        unless: None,
        fix: "validate the path with basename()/realpath() and an allow-list",
    },
    LineRule {
        id: "extract-input",
        title: "extract() on user input (variable overwrite)",
        severity: Severity::High,
        pattern: r"\bextract\s*\(.*INPUT",
        unless: None,
        fix: "access array keys explicitly instead of extract()",
    },
    LineRule {
        id: "open-redirect",
        title: "Open redirect",
        severity: Severity::Medium,
        pattern: r"\b(wp_redirect|header\s*\(\s*['\x22]Location)\b.*INPUT",
        unless: Some(r"wp_validate_redirect"),
        fix: "use wp_safe_redirect()",
    },
    LineRule {
        id: "raw-upload",
        title: "Raw file upload handling",
        severity: Severity::Medium,
        pattern: r"\bmove_uploaded_file\s*\(",
        unless: None,
        fix: "use wp_handle_upload() and check file type with wp_check_filetype()",
    },
    LineRule {
        id: "rest-public",
        title: "REST route open to everyone",
        severity: Severity::Medium,
        pattern: r"['\x22]permission_callback['\x22]\s*=>\s*['\x22]__return_true['\x22]",
        unless: None,
        fix: "make sure this endpoint is meant to be public; otherwise check current_user_can()",
    },
    LineRule {
        id: "sslverify-off",
        title: "TLS verification disabled",
        severity: Severity::Medium,
        pattern: r"['\x22]sslverify['\x22]\s*=>\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)",
        unless: None,
        fix: "keep TLS verification enabled",
    },
];

struct Compiled {
    rule: &'static LineRule,
    re: Regex,
    unless: Option<Regex>,
}

fn compiled() -> &'static [Compiled] {
    static C: OnceLock<Vec<Compiled>> = OnceLock::new();
    C.get_or_init(|| {
        LINE_RULES
            .iter()
            .map(|r| Compiled {
                rule: r,
                re: Regex::new(&r.pattern.replace("INPUT", INPUT)).expect(r.id),
                unless: r.unless.map(|u| Regex::new(u).expect(r.id)),
            })
            .collect()
    })
}

pub fn scan(file: &str, lines: &[&str]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut in_block_comment = false;
    for (i, raw) in lines.iter().enumerate() {
        let line = strip_comments(raw, &mut in_block_comment);
        if line.trim().is_empty() || raw.contains("wp-vuln-scan-ignore") {
            continue;
        }
        let mut hit_input_rule = false;
        for c in compiled() {
            // Don't double-report generic rules when the input-specific one fired.
            if hit_input_rule && matches!(c.rule.id, "eval" | "shell-exec" | "sqli-concat") {
                continue;
            }
            if c.re.is_match(&line) && !c.unless.as_ref().is_some_and(|u| u.is_match(&line)) {
                if c.rule.id.ends_with("-input") || c.rule.id == "lfi" {
                    hit_input_rule = true;
                }
                out.push(Finding {
                    rule: c.rule.id,
                    title: c.rule.title,
                    severity: c.rule.severity,
                    file: file.to_string(),
                    line: i + 1,
                    code: raw.trim().chars().take(160).collect(),
                    fix: c.rule.fix,
                });
            }
        }
    }
    out
}
