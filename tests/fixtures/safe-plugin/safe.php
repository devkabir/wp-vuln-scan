<?php
// Every function here is SAFE. Any finding is a false positive.

// S01 prepared query
function s01() { global $wpdb;
	$id = absint( $_GET['id'] );
	$wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->posts} WHERE ID = %d", $id ) );
}

// S02 table name interpolation (identifiers cannot be prepared before WP 6.2)
function s02() { global $wpdb;
	$table = $wpdb->prefix . 'my_table';
	$wpdb->query( "DROP TABLE IF EXISTS $table" );
	$wpdb->get_results( "DESCRIBE `$table`" );
}

// S03 escaped output
function s03() {
	$q = sanitize_text_field( wp_unslash( $_GET['q'] ?? '' ) );
	echo esc_html( $q );
}

// S04 intval'd input in query
function s04() { global $wpdb;
	$id = (int) $_GET['id'];
	$wpdb->query( "DELETE FROM t WHERE id = $id" );
}

// S05 safe redirect
function s05() {
	wp_safe_redirect( $_GET['redirect_to'] );
	exit;
}

// S06 AJAX with nonce + capability
add_action( 'wp_ajax_s06', 's06' );
function s06() {
	check_ajax_referer( 's06' );
	if ( ! current_user_can( 'manage_options' ) ) { wp_die(); }
	update_option( 's06', sanitize_text_field( wp_unslash( $_POST['v'] ) ) );
}

// S07 REST route with permission callback
add_action( 'rest_api_init', function () {
	register_rest_route( 'x/v1', '/y', array(
		'methods'             => 'GET',
		'callback'            => 's07',
		'permission_callback' => function () { return current_user_can( 'edit_posts' ); },
	) );
} );

// S08 methods named like dangerous functions
function s08( $db ) {
	$db->exec( 'VACUUM' );
	$stmt = $db->query( 'SELECT 1' );
	$x = My_Class::system( 'arg' );
	curl_exec( curl_init() );
}

// S09 strings and comments containing sink names
function s09() {
	$help = 'Do not call eval() or system() here.';
	// echo $_GET['x'];
	/* $wpdb->query( "x" . $_GET['y'] ); */
	echo esc_html( $help );
}

// S10 isset / empty checks on input are not sinks
function s10() {
	if ( isset( $_GET['page'] ) && 'my-page' === $_GET['page'] ) { return true; }
	return ! empty( $_POST['flag'] );
}

// S11 safe include of a constant path
function s11() {
	include plugin_dir_path( __FILE__ ) . 'templates/settings.php';
}

// S12 nonce check result used properly in admin_post handler
add_action( 'admin_post_s12', 's12' );
function s12() {
	if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 's12' ) ) { wp_die(); }
	if ( ! current_user_can( 'manage_options' ) ) { wp_die(); }
	update_option( 's12', absint( $_POST['n'] ) );
}
