use super::body::{body_at, handler_bodies};
use super::{Finding, Severity};
use regex::Regex;

/// File-level rules: things that need context beyond one line.
pub const FILE_RULES: &[(&str, &str, Severity, &str)] = &[
    ("ajax-no-nonce", "AJAX handler without nonce check (CSRF)", Severity::High, "call check_ajax_referer() in the handler"),
    ("ajax-no-cap", "AJAX handler without capability check", Severity::Medium, "check current_user_can() in the handler"),
    ("ajax-nopriv", "AJAX handler open to logged-out users", Severity::Low, "confirm wp_ajax_nopriv_ is intended"),
    ("ajax-dynamic", "AJAX handler set at runtime (not resolved)", Severity::Low, "review each handler for check_ajax_referer() and current_user_can()"),
    ("rest-no-permission", "REST route without permission_callback", Severity::High, "add a permission_callback to register_rest_route()"),
    ("form-no-nonce", "Handles POST data without nonce verification", Severity::Medium, "verify with wp_verify_nonce()/check_admin_referer()"),
];

fn file_rule(id: &str) -> &'static (&'static str, &'static str, Severity, &'static str) {
    FILE_RULES.iter().find(|r| r.0 == id).unwrap()
}

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

/// How the callback argument of `add_action( 'wp_ajax_…', <callback> )` names its handler.
/// WP core (wp-admin/admin-ajax.php) only maps `action` to a callback and runs
/// do_action(); the nonce/cap check lives in the callback body, so only the
/// second argument matters, never the hook name.
enum Callback {
    /// `'func'`, `array( $this, 'm' )`, `[ X::class, 'm' ]`.
    Named(String),
    /// `function () {…}` / `fn () =>` on the same line or below.
    Closure,
    /// `$callback`, `'wp_ajax_' . str_replace(…)`, etc.: unknown until runtime.
    Dynamic,
}

fn ajax_callback(line: &str) -> Callback {
    let arg = re(r#"add_action\s*\(\s*['"]wp_ajax_[^,]*,\s*(.*)$"#)
        .captures(line)
        .and_then(|c| c.get(1))
        .map_or("", |m| m.as_str().trim());
    if let Some(c) = re(r#"^['"]([A-Za-z_]\w*)['"]\s*[,)]"#).captures(arg) {
        return Callback::Named(c[1].to_string());
    }
    if re(r"^(array\s*\(|\[)").is_match(arg) {
        if let Some(c) = re(r#"['"]([A-Za-z_]\w*)['"]"#).captures_iter(arg).last() {
            return Callback::Named(c[1].to_string());
        }
    }
    if re(r"^(static\s+)?(function|fn)\b").is_match(arg) {
        return Callback::Closure;
    }
    Callback::Dynamic
}

/// `lines` must be slices of `src`: the closure offset is taken from their pointers.
pub fn scan(file: &str, src: &str, lines: &[&str], all: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mk = |id: &str, line: usize, code: &str| {
        let (rid, title, sev, fix) = file_rule(id);
        Finding { rule: rid, title, severity: *sev, file: file.to_string(), line, code: code.trim().to_string(), fix }
    };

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
            let srcs = match ajax_callback(l) {
                Callback::Named(n) => handler_bodies(&n, src, all),
                Callback::Closure => {
                    let at = l.as_ptr() as usize - src.as_ptr() as usize + m.get(0).map_or(0, |x| x.start());
                    vec![body_at(src, at).unwrap_or(src)]
                }
                Callback::Dynamic => {
                    out.push(mk("ajax-dynamic", i + 1, l));
                    if m.get(1).is_some() {
                        out.push(mk("ajax-nopriv", i + 1, l));
                    }
                    continue;
                }
            };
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
