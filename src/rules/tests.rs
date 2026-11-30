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

#[test]
fn ajax_dynamic_core_registration() {
    // wp-admin/admin-ajax.php:162: callback name is built at runtime.
    let core = "add_action( 'wp_ajax_' . $_GET['action'], 'wp_ajax_' . str_replace( '-', '_', $_GET['action'] ), 1 );";
    assert_eq!(ids(core), vec!["ajax-dynamic"]);
    let var = "add_action( 'wp_ajax_nopriv_' . $route, $callback );";
    assert_eq!(ids(var), vec!["ajax-dynamic", "ajax-nopriv"]);
}

#[test]
fn ajax_resolves_named_handler_not_hook() {
    // wp-admin/admin-ajax.php:174: array callback, handler defined elsewhere.
    let reg = "add_action( 'wp_ajax_check_plugin_dependencies', array( 'WP_Plugin_Dependencies', 'check_plugin_dependencies_during_ajax' ) );";
    let handler = "public static function check_plugin_dependencies_during_ajax() { check_ajax_referer( 'updates' ); if ( ! current_user_can( 'activate_plugins' ) ) {} }";
    let all = vec![("h.php".to_string(), handler.to_string())];
    assert!(scan_source("t.php", reg, &all).is_empty());
    // Same registration without the handler checks is still flagged.
    let bare = vec![("h.php".to_string(), "function check_plugin_dependencies_during_ajax() {}".to_string())];
    let r: Vec<_> = scan_source("t.php", reg, &bare).into_iter().map(|f| f.rule).collect();
    assert_eq!(r, vec!["ajax-no-nonce", "ajax-no-cap"]);
}

#[test]
fn ajax_checks_only_the_handler_method_body() {
    let reg = "add_action( 'wp_ajax_defender_webauthn_verify_response', array( $this, 'handle_verify_response_request' ) );\n";
    // Nonce/cap in a different method of the same file must not count.
    let other = format!("{reg}function other() {{ check_ajax_referer( 'a' ); current_user_can( 'x' ); }}\nfunction handle_verify_response_request() {{ $s = '}}'; return 1; }}");
    assert_eq!(ids(&other), vec!["ajax-no-nonce", "ajax-no-cap"]);
    // Checks inside the handler (after a string and comment holding braces) count.
    let own = format!("{reg}public function handle_verify_response_request() {{\n $s = '}}'; // }}\n if ( ! wp_verify_nonce( $n, 'a' ) || ! current_user_can( 'read' ) ) {{ return; }}\n}}");
    assert!(ids(&own).is_empty());
    // Closure handler: only its own body counts.
    let closure = "add_action( 'wp_ajax_x', function () { echo 1; } );\nfunction y() { check_ajax_referer( 'a' ); current_user_can( 'x' ); }";
    assert_eq!(ids(closure), vec!["ajax-no-nonce", "ajax-no-cap"]);
}
