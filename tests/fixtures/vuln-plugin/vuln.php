<?php
// Each function holds ONE known vulnerability. Marker comment = expected rule.

// V01 sqli: two-step taint
function v01() { global $wpdb;
	$id = $_GET['id'];
	$wpdb->query( "DELETE FROM {$wpdb->posts} WHERE ID = $id" );
}

// V02 sqli: input concatenated on a separate line
function v02() { global $wpdb;
	$sql = "SELECT * FROM t WHERE name = '" . $_POST['name'] . "'";
	$wpdb->get_results( $sql );
}

// V03 sqli: prepare() used wrongly (input interpolated into the format string)
function v03() { global $wpdb;
	$wpdb->get_results( $wpdb->prepare( "SELECT * FROM t WHERE a = {$_GET['a']} AND b = %d", 1 ) );
}

// V04 sqli: sanitize_text_field is NOT SQL-safe, ORDER BY injection
function v04() { global $wpdb;
	$order = sanitize_text_field( $_GET['orderby'] );
	$wpdb->get_results( "SELECT * FROM t ORDER BY $order" );
}

// V05 xss: two-step
function v05() {
	$q = $_GET['q'];
	echo '<div>' . $q . '</div>';
}

// V06 xss: short echo tag in template
function v06() { ?>
	<input value="<?= $_GET['val'] ?>">
<?php }

// V07 xss: wrong escaper for context (esc_html inside href)
function v07() {
	echo '<a href="' . esc_html( $_GET['url'] ) . '">x</a>';
}

// V08 xss: printf with input as argument
function v08() {
	printf( '<p>%s</p>', $_REQUEST['msg'] );
}

// V09 rce: two-step
function v09() {
	$cmd = $_POST['cmd'];
	shell_exec( $cmd );
}

// V10 object injection: two-step
function v10() {
	$data = $_COOKIE['prefs'];
	$prefs = unserialize( base64_decode( $data ) );
}

// V11 lfi: two-step
function v11() {
	$tpl = $_GET['tpl'];
	include plugin_dir_path( __FILE__ ) . 'templates/' . $tpl . '.php';
}

// V12 path traversal: two-step delete
function v12() {
	$file = $_POST['file'];
	unlink( WP_CONTENT_DIR . '/uploads/' . $file );
}

// V13 open redirect: two-step
function v13() {
	$to = $_GET['redirect_to'];
	wp_redirect( $to );
	exit;
}

// V14 privilege escalation: update_option with user-controlled name and value
function v14() {
	update_option( $_POST['key'], $_POST['value'] );
}

// V15 privilege escalation: user meta from input
function v15() {
	update_user_meta( get_current_user_id(), $_POST['meta_key'], $_POST['meta_value'] );
}

// V16 SSRF: remote request to user URL
function v16() {
	wp_remote_get( $_GET['feed'] );
}

// V17 REST: user input from WP_REST_Request into SQL
function v17( WP_REST_Request $request ) { global $wpdb;
	$id = $request->get_param( 'id' );
	return $wpdb->get_row( "SELECT * FROM t WHERE id = $id" );
}

// V18 admin_init without capability check (runs for any logged-in user, also admin-ajax)
add_action( 'admin_init', 'v18' );
function v18() {
	if ( isset( $_POST['reset'] ) ) {
		delete_option( 'my_plugin_settings' );
	}
}

// V19 nonce checked but result ignored (wp_verify_nonce returns bool)
add_action( 'wp_ajax_v19', 'v19' );
function v19() {
	wp_verify_nonce( $_POST['nonce'], 'v19' );
	if ( current_user_can( 'manage_options' ) ) { update_option( 'x', sanitize_text_field( $_POST['x'] ) ); }
}

// V20 weak comparison / auth bypass with ==
function v20() {
	if ( $_GET['token'] == get_option( 'secret_token' ) ) { do_action( 'grant' ); }
}

// V21 insecure randomness for tokens
function v21() {
	$token = md5( rand() );
	update_option( 'reset_token', $token );
}

// V22 hardcoded secret
define( 'MY_API_KEY', 'api_secret_9f8e7d6c5b4a3210fedcba98' );

// V23 extract on two-step input
function v23() {
	$args = $_POST;
	extract( $args );
}

// V24 multiline call: input on a different line than the sink
function v24() { global $wpdb;
	$wpdb->query(
		"UPDATE t SET a = 1 WHERE id = " . $_GET['id']
	);
}

// V25 file upload without type check
function v25() {
	move_uploaded_file( $_FILES['f']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . $_FILES['f']['name'] );
}
