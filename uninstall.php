<?php
/**
 * Uninstall handler.
 *
 * By default, audit history is preserved. Define
 * PEAA_DELETE_DATA_ON_UNINSTALL as true in wp-config.php to remove plugin data.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

// El bloqueo es temporal y nunca debe sobrevivir a la desinstalación.
delete_option( 'peaa_action_log_lock' );

if ( ! defined( 'PEAA_DELETE_DATA_ON_UNINSTALL' ) || ! PEAA_DELETE_DATA_ON_UNINSTALL ) {
	return;
}

delete_option( 'peaa_action_log' );
delete_option( 'peaa_trusted_users' );
delete_option( 'peaa_persistent_state_version' );
$peaa_meta_keys = [
	'peaa_managed_status',
	'peaa_last_action',
	'peaa_action_date',
	'peaa_executor',
	'peaa_original_roles',
	'peaa_original_caps',
	'peaa_original_user_level',
];

foreach ( $peaa_meta_keys as $peaa_meta_key ) {
	delete_metadata( 'user', 0, $peaa_meta_key, '', true );
}
