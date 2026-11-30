use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;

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

pub struct Compiled {
    pub rule: &'static LineRule,
    pub re: Regex,
    pub unless: Option<Regex>,
}

pub fn compiled() -> &'static [Compiled] {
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

/// File-level rules: things that need context beyond one line.
pub const FILE_RULES: &[(&str, &str, Severity, &str)] = &[
    ("ajax-no-nonce", "AJAX handler without nonce check (CSRF)", Severity::High, "call check_ajax_referer() in the handler"),
    ("ajax-no-cap", "AJAX handler without capability check", Severity::Medium, "check current_user_can() in the handler"),
    ("ajax-nopriv", "AJAX handler open to logged-out users", Severity::Low, "confirm wp_ajax_nopriv_ is intended"),
    ("rest-no-permission", "REST route without permission_callback", Severity::High, "add a permission_callback to register_rest_route()"),
    ("form-no-nonce", "Handles POST data without nonce verification", Severity::Medium, "verify with wp_verify_nonce()/check_admin_referer()"),
];

fn file_rule(id: &str) -> &'static (&'static str, &'static str, Severity, &'static str) {
    FILE_RULES.iter().find(|r| r.0 == id).unwrap()
}

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

/// Sources of files that define `function <name>(`, falling back to the current file.
fn handler_sources<'a>(line: &str, src: &'a str, all: &'a [(String, String)]) -> Vec<&'a str> {
    // Handler name = last quoted string on the add_action line.
    let name = re(r#"['"]([A-Za-z_][A-Za-z0-9_]*)['"]"#)
        .captures_iter(line)
        .last()
        .map(|c| c[1].to_string());
    let mut found: Vec<&str> = match name {
        Some(n) => {
            let def = re(&format!(r"function\s+&?{}\s*\(", regex::escape(&n)));
            all.iter().filter(|(_, s)| def.is_match(s)).map(|(_, s)| s.as_str()).collect()
        }
        None => vec![],
    };
    if found.is_empty() {
        found.push(src);
    }
    found
}

pub fn scan_source(file: &str, src: &str, all: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut in_block_comment = false;

    let mk = |id: &str, line: usize, code: &str| {
        let (rid, title, sev, fix) = file_rule(id);
        Finding { rule: rid, title, severity: *sev, file: file.to_string(), line, code: code.trim().to_string(), fix }
    };

    // Line rules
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

    // File-level rules
    let has_nonce = re(r"check_ajax_referer|wp_verify_nonce|check_admin_referer").is_match(src);
    let ajax = re(r#"add_action\s*\(\s*['"]wp_ajax_(nopriv_)?"#);
    let rest = re(r"register_rest_route\s*\(");
    let post = re(r"\$_POST\s*\[");

    let mut reported_post = false;
    for (i, l) in lines.iter().enumerate() {
        if l.contains("wp-vuln-scan-ignore") {
            continue;
        }
        if let Some(m) = ajax.captures(l) {
            let srcs = handler_sources(l, src, all);
            let nonce_re = re(r"check_ajax_referer|wp_verify_nonce|check_admin_referer");
            let cap_re = re(r"current_user_can|user_can\s*\(");
            if !srcs.iter().any(|s| nonce_re.is_match(s)) {
                out.push(mk("ajax-no-nonce", i + 1, l));
            }
            if m.get(1).is_some() {
                out.push(mk("ajax-nopriv", i + 1, l));
            } else if !srcs.iter().any(|s| cap_re.is_match(s)) {
                out.push(mk("ajax-no-cap", i + 1, l));
            }
        }
        if rest.is_match(l) {
            // Look at the call body: until parentheses balance (max 60 lines).
            let mut depth = 0i32;
            let mut body = String::new();
            for nl in lines.iter().skip(i).take(60) {
                body.push_str(nl);
                body.push('\n');
                depth += nl.matches('(').count() as i32 - nl.matches(')').count() as i32;
                if depth <= 0 {
                    break;
                }
            }
            if !body.contains("permission_callback") {
                out.push(mk("rest-no-permission", i + 1, l));
            }
        }
        if !has_nonce && !reported_post && post.is_match(l) {
            reported_post = true;
            out.push(mk("form-no-nonce", i + 1, l));
        }
    }

    out
}

/// Remove // # and /* */ comments (roughly; ignores comment markers inside strings poorly but good enough).
fn strip_comments(line: &str, in_block: &mut bool) -> String {
    let mut out = String::new();
    let b = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        if *in_block {
            if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                out.push_str(line.get(i - 2..i.min(b.len())).unwrap_or(""));
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if c == b'\'' || c == b'"' {
            quote = Some(c);
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            *in_block = true;
            i += 2;
            continue;
        } else if (c == b'/' && b.get(i + 1) == Some(&b'/')) || c == b'#' {
            break;
        }
        let start = i;
        i += 1;
        while i < b.len() && !line.is_char_boundary(i) {
            i += 1;
        }
        out.push_str(&line[start..i]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(src: &str) -> Vec<&'static str> {
        scan_source("t.php", src, &[]).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn detects_sqli() {
        assert!(ids(r#"$wpdb->query("SELECT * FROM t WHERE id = " . $_GET['id']);"#).contains(&"sqli-input"));
        assert!(ids(r#"$wpdb->get_results("SELECT * FROM t WHERE id = $id");"#).contains(&"sqli-concat"));
        assert!(ids(r#"$wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE id = %d", $_GET['id']));"#).is_empty());
    }

    #[test]
    fn detects_xss() {
        assert!(ids(r#"echo $_GET['q'];"#).contains(&"xss-echo"));
        assert!(!ids(r#"echo esc_html($_GET['q']);"#).contains(&"xss-echo"));
    }

    #[test]
    fn ignores_comments() {
        assert!(ids(r#"// echo $_GET['q'];"#).is_empty());
        assert!(ids("/* eval($x); */").is_empty());
        assert!(ids("eval($x); // wp-vuln-scan-ignore").is_empty());
    }

    #[test]
    fn ajax_and_rest() {
        let src = "add_action('wp_ajax_save', 'save');\nregister_rest_route('a/v1', '/x', array(\n 'callback' => 'cb',\n));";
        let r = ids(src);
        assert!(r.contains(&"ajax-no-nonce"));
        assert!(r.contains(&"ajax-no-cap"));
        assert!(r.contains(&"rest-no-permission"));
        let ok = "add_action('wp_ajax_save','s'); check_ajax_referer('x'); current_user_can('manage_options');";
        assert!(ids(ok).is_empty());
    }
}
