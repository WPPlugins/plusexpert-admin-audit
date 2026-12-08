<?php
/**
 * actions.php — Acciones de remediación sobre usuarios.
 *
 * Direct database queries and transactional writes are intentional.
 * Privilege changes must bypass potential malware filters on user meta APIs
 * and must be atomic where possible.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Guardar el estado de una acción reversible.
 */
function peaa_set_managed_state( int $user_id, string $action, array $payload = [] ): void {
	update_user_meta( $user_id, 'peaa_managed_status', $action );
	update_user_meta( $user_id, 'peaa_last_action', $action );
	update_user_meta( $user_id, 'peaa_action_date', current_time( 'Y-m-d H:i:s' ) );
	update_user_meta( $user_id, 'peaa_executor', wp_get_current_user()->user_login );

	foreach ( [ 'original_roles', 'original_caps', 'original_user_level' ] as $key ) {
		if ( array_key_exists( $key, $payload ) ) {
			update_user_meta( $user_id, 'peaa_' . $key, $payload[ $key ] );
		}
	}
}

/**
 * Limpiar el estado persistente de una acción.
 */
function peaa_clear_managed_state( int $user_id ): void {
	foreach ( [
		'peaa_managed_status',
		'peaa_last_action',
		'peaa_action_date',
		'peaa_executor',
		'peaa_original_roles',
		'peaa_original_caps',
		'peaa_original_user_level',
	] as $meta_key ) {
		delete_user_meta( $user_id, $meta_key );
	}
}

/**
 * Obtener el estado persistente de un usuario.
 */
function peaa_get_managed_state( int $user_id ): ?array {
	$status = get_user_meta( $user_id, 'peaa_managed_status', true );

	if ( empty( $status ) ) {
		return null;
	}

	return [
		'action'              => (string) $status,
		'date'                => (string) get_user_meta( $user_id, 'peaa_action_date', true ),
		'executor'            => (string) get_user_meta( $user_id, 'peaa_executor', true ),
		'original_roles'      => (array) get_user_meta( $user_id, 'peaa_original_roles', true ),
		'original_caps'       => get_user_meta( $user_id, 'peaa_original_caps', true ),
		'original_user_level' => get_user_meta( $user_id, 'peaa_original_user_level', true ),
	];
}

/**
 * Obtener IDs gestionados mediante SQL directo.
 */
function peaa_get_managed_user_ids(): array {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$ids = $wpdb->get_col(
		$wpdb->prepare(
			"SELECT DISTINCT user_id
			FROM {$wpdb->usermeta}
			WHERE meta_key = %s",
			'peaa_managed_status'
		)
	);

	$managed_ids = array_map( 'intval', (array) $ids );
	$log = get_option( 'peaa_action_log', [] );
	$latest_active = [];

	if ( is_array( $log ) ) {
		foreach ( $log as $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['user_id'] ) || ! empty( $entry['reversed'] ) || ! empty( $entry['superseded'] ) ) {
				continue;
			}
			$latest_active[ (int) $entry['user_id'] ] = $entry;
		}
	}

	$unconfirmed_ids = [];
	foreach ( $latest_active as $uid => $entry ) {
		$action = (string) ( $entry['action'] ?? '' );
		$status = (string) ( $entry['status'] ?? 'completed' );
		if ( ! in_array( $action, [ 'trust', 'degrade', 'block' ], true ) ) {
			continue;
		}
		if ( in_array( $action, [ 'degrade', 'block' ], true ) && in_array( $status, [ 'pending', 'partial' ], true ) && ! peaa_log_entry_privileges_committed( $entry ) ) {
			// Do not hide a user from the pending scan until privilege removal is committed.
			$unconfirmed_ids[ $uid ] = true;
			continue;
		}
		$managed_ids[] = (int) $uid;
	}

	$managed_ids = array_values( array_unique( array_filter( array_map( 'intval', $managed_ids ) ) ) );
	return array_values( array_filter( $managed_ids, static function ( $uid ) use ( $unconfirmed_ids ) {
		return ! isset( $unconfirmed_ids[ $uid ] );
	} ) );
}

/**
 * Decide whether a legacy/current remediation log entry has a confirmed privilege commit.
 * Older 1.10.2 partial entries are recognized only when their stored note explicitly
 * records that the privilege transaction completed; unknown partial states fail closed.
 */
function peaa_log_entry_privileges_committed( array $entry ): bool {
	if ( array_key_exists( 'privileges_committed', $entry ) ) {
		return true === $entry['privileges_committed'];
	}
	$status = (string) ( $entry['status'] ?? 'completed' );
	if ( 'completed' === $status ) {
		return true;
	}
	if ( 'partial' !== $status ) {
		return false;
	}
	$notes = (string) ( $entry['notes'] ?? '' );
	return false !== strpos( $notes, 'Privilegios reemplazados, pero la revocación de sesiones' )
		|| false !== strpos( $notes, 'La retirada transaccional de privilegios fue confirmada' );
}

/**
 * Obtener la última acción activa de un usuario.
 *
 * @return array{index:int,entry:array}|null
 */
function peaa_get_latest_active_log_entry( int $user_id ): ?array {
	$log = get_option( 'peaa_action_log', [] );

	if ( ! is_array( $log ) ) {
		return null;
	}

	foreach ( array_reverse( $log, true ) as $index => $entry ) {
		if (
			is_array( $entry ) &&
			isset( $entry['user_id'] ) &&
			(int) $entry['user_id'] === $user_id &&
			empty( $entry['reversed'] ) &&
			empty( $entry['superseded'] )
		) {
			return [
				'index' => (int) $index,
				'entry' => $entry,
			];
		}
	}

	return null;
}

/**
 * Comprobar los permisos específicos requeridos por cada acción.
 *
 * Se conserva manage_options como permiso base y se añaden las capacidades
 * específicas de gestión de usuarios.
 */
function peaa_can_run_action( int $user_id, string $action ): bool {
	if ( is_multisite() && in_array( $action, [ 'degrade', 'block' ], true ) ) {
		return false;
	}

	if (
		$user_id <= 0 ||
		$user_id === 1 ||
		get_current_user_id() === $user_id ||
		( is_multisite() && is_super_admin( $user_id ) )
	) {
		return false;
	}

	$actor_id = get_current_user_id();

	if (
		! current_user_can( 'manage_options' ) ||
		! peaa_user_has_raw_capability( $actor_id, 'manage_options' )
	) {
		return false;
	}

	if ( $action === 'trust' ) {
		return current_user_can( 'edit_user', $user_id )
			&& peaa_user_has_raw_capability( $actor_id, 'edit_users' );
	}

	if ( $action === 'degrade' || $action === 'block' ) {
		return current_user_can( 'promote_users' )
			&& current_user_can( 'edit_user', $user_id )
			&& peaa_user_has_raw_capability( $actor_id, 'promote_users' )
			&& peaa_user_has_raw_capability( $actor_id, 'edit_users' );
	}

	if ( $action === 'delete' ) {
		return current_user_can( 'delete_users' )
			&& current_user_can( 'delete_user', $user_id )
			&& peaa_user_has_raw_capability( $actor_id, 'delete_users' );
	}

	if ( $action === 'revert' ) {
		$active = peaa_get_latest_active_log_entry( $user_id );

		if ( ! $active ) {
			return false;
		}

		$original_action = $active['entry']['action'] ?? '';

		if ( $original_action === 'trust' ) {
			return true;
		}

		if ( $original_action === 'delete' ) {
			return false;
		}

		return current_user_can( 'promote_users' )
			&& current_user_can( 'edit_user', $user_id )
			&& peaa_user_has_raw_capability( $actor_id, 'promote_users' )
			&& peaa_user_has_raw_capability( $actor_id, 'edit_users' );
	}

	return false;
}

/**
 * Capturar una instantánea de los privilegios originales.
 */
function peaa_get_user_security_snapshot( int $user_id ): array {
	$raw       = peaa_get_raw_user_privileges( $user_id );
	$roles     = [];
	$wp_roles  = wp_roles();

	foreach ( (array) $raw['caps'] as $capability => $granted ) {
		if ( is_string( $capability ) && $granted && $wp_roles->is_role( $capability ) ) {
			$roles[] = $capability;
		}
	}

	return [
		'original_roles'      => array_values( $roles ),
		'original_caps'       => (array) $raw['caps'],
		'original_user_level' => $raw['user_level'],
		'cap_meta_exists'     => (bool) $raw['cap_meta_exists'],
		'level_meta_exists'   => (bool) $raw['level_meta_exists'],
	];
}
/**
 * Invalidar las cachés de usuario después de modificar usermeta directamente.
 */
function peaa_clean_user_security_cache( int $user_id ): void {
	wp_cache_delete( $user_id, 'user_meta' );
	clean_user_cache( $user_id );
}

/**
 * Escribir directamente las capacidades del sitio para evitar que filtros
 * de metadatos instalados por código malicioso intercepten la remediación.
 *
 * @param int        $user_id
 * @param array      $caps
 * @param int|null   $user_level
 * @param bool       $write_level
 * @return bool
 */
function peaa_table_supports_transactions( string $table ): bool {
	global $wpdb;
	static $request_cache = [];

	$table = (string) $table;
	if ( array_key_exists( $table, $request_cache ) ) {
		return $request_cache[ $table ];
	}

	$status = $wpdb->get_row( $wpdb->prepare( "SHOW TABLE STATUS WHERE Name = %s", $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- SHOW TABLE STATUS is required to verify transaction support; the result is cached for the remainder of this request above.
	$request_cache[ $table ] = is_object( $status )
		&& ! empty( $status->Engine )
		&& in_array( strtolower( (string) $status->Engine ), [ 'innodb', 'ndbcluster', 'xtradb' ], true );
	return $request_cache[ $table ];
}

/**
 * Reemplazar capabilities y user_level de forma transaccional.
 */
function peaa_write_raw_site_privileges( int $user_id, array $caps, ?int $user_level, bool $write_level = true ): bool {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	if ( ! peaa_table_supports_transactions( $wpdb->usermeta ) || false === $wpdb->query( 'START TRANSACTION' ) ) {
		return false;
	}

	$cap_key   = peaa_get_capabilities_meta_key();
	$level_key = peaa_get_user_level_meta_key();
	$success   = false;

	try {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$ok = false !== $wpdb->delete( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $cap_key ], [ '%d', '%s' ] );
		if ( $ok && $write_level ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$ok = false !== $wpdb->delete( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $level_key ], [ '%d', '%s' ] );
		}
		if ( $ok && ! empty( $caps ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$ok = false !== $wpdb->insert( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $cap_key, 'meta_value' => maybe_serialize( $caps ) ], [ '%d', '%s', '%s' ] );
		}
		if ( $ok && $write_level && null !== $user_level ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$ok = false !== $wpdb->insert( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $level_key, 'meta_value' => (string) $user_level ], [ '%d', '%s', '%s' ] );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		if ( $ok && false !== $wpdb->query( 'COMMIT' ) ) {
			$success = true;
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$wpdb->query( 'ROLLBACK' );
		}
	} catch ( Throwable $error ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$wpdb->query( 'ROLLBACK' );
	}

	peaa_clean_user_security_cache( $user_id );
	return $success;
}

/**
 * Eliminar las capabilities y el nivel del sitio actual de forma transaccional.
 */
function peaa_clear_site_privileges( int $user_id ): bool {
	global $wpdb;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	if ( ! peaa_table_supports_transactions( $wpdb->usermeta ) || false === $wpdb->query( 'START TRANSACTION' ) ) {
		return false;
	}
	$cap_key = peaa_get_capabilities_meta_key();
	$level_key = peaa_get_user_level_meta_key();
	$success = false;
	try {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$caps_deleted = $wpdb->delete( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $cap_key ], [ '%d', '%s' ] );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$level_deleted = false !== $caps_deleted ? $wpdb->delete( $wpdb->usermeta, [ 'user_id' => $user_id, 'meta_key' => $level_key ], [ '%d', '%s' ] ) : false;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		if ( false !== $caps_deleted && false !== $level_deleted && false !== $wpdb->query( 'COMMIT' ) ) {
			$success = true;
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$wpdb->query( 'ROLLBACK' );
		}
	} catch ( Throwable $error ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$wpdb->query( 'ROLLBACK' );
	}
	if ( $success ) {
		peaa_clean_user_security_cache( $user_id );
	}
	return $success;
}

/**
 * Revocar contraseñas de aplicación y eliminar el metadato directamente
 * como defensa adicional ante filtros que intercepten la API de metadatos.
 */
function peaa_revoke_application_passwords( int $user_id ): bool {
	global $wpdb;

	if (
		class_exists( 'WP_Application_Passwords' ) &&
		is_callable( [ 'WP_Application_Passwords', 'delete_all_application_passwords' ] )
	) {
		WP_Application_Passwords::delete_all_application_passwords( $user_id );
	}

	// Direct table deletion is retained as a defense-in-depth fallback after the WordPress API call.
	$deleted = $wpdb->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Direct deletion is a defense-in-depth fallback after the WordPress API call.
		$wpdb->usermeta,
		// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Restricts deletion to one user's fixed application-password metadata key.
		[ 'user_id' => $user_id, 'meta_key' => '_application_passwords' ],
		[ '%d', '%s' ]
	);

	peaa_clean_user_security_cache( $user_id );

	return false !== $deleted;
}

/**
 * Revocar todas las sesiones activas del usuario.
 */
function peaa_revoke_user_sessions( int $user_id ): bool {
	global $wpdb;

	if ( class_exists( 'WP_Session_Tokens' ) ) {
		WP_Session_Tokens::get_instance( $user_id )->destroy_all();
	}

	// Asegurar que no sobreviva un token si un filtro de metadata intercepta
	// la eliminación realizada por la API de sesiones de WordPress.
	// Direct table deletion is retained as a defense-in-depth fallback after the WordPress session API call.
	$deleted = $wpdb->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Direct deletion is a defense-in-depth fallback after the WordPress session API call.
		$wpdb->usermeta,
		// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Restricts deletion to one user's fixed session-token metadata key.
		[ 'user_id' => $user_id, 'meta_key' => '_session_tokens' ],
		[ '%d', '%s' ]
	);

	peaa_clean_user_security_cache( $user_id );

	return false !== $deleted;
}

/**
 * Restaurar una instantánea de privilegios guardada previamente.
 *
 * Nunca se presupone el rol administrator si el historial está incompleto.
 */
function peaa_restore_user_security_snapshot( int $user_id, array $entry ): array {
	if ( isset( $entry['original_caps'] ) && is_array( $entry['original_caps'] ) ) {
		$restored_caps = [];

		foreach ( $entry['original_caps'] as $capability => $granted ) {
			if (
				is_string( $capability ) &&
				preg_match( '/^[A-Za-z0-9_\\-]+$/D', $capability ) &&
				( is_bool( $granted ) || is_int( $granted ) || is_string( $granted ) )
			) {
				$restored_caps[ $capability ] = $granted;
			}
		}

		if ( ! empty( $entry['original_caps'] ) && empty( $restored_caps ) ) {
			return [
				'ok'    => false,
				'error' => 'La instantánea de capacidades contiene datos no válidos. No se restauró ningún privilegio.',
			];
		}
	} else {
		$roles = isset( $entry['original_roles'] ) && is_array( $entry['original_roles'] )
			? array_values( array_filter( array_map( 'sanitize_key', $entry['original_roles'] ) ) )
			: [];

		if ( empty( $roles ) ) {
			return [
				'ok'    => false,
				'error' => 'El historial no contiene una instantánea válida de los privilegios originales. No se restauró ningún rol.',
			];
		}

		$restored_caps = [];
		$wp_roles      = wp_roles();

		foreach ( $roles as $role ) {
			if ( $wp_roles->is_role( $role ) ) {
				$restored_caps[ $role ] = true;
			}
		}

		if ( empty( $restored_caps ) ) {
			return [
				'ok'    => false,
				'error' => 'Los roles originales ya no existen o no son válidos. No se restauró ningún privilegio.',
			];
		}

	}

	$original_level = array_key_exists( 'original_user_level', $entry ) && $entry['original_user_level'] !== null
		? (int) $entry['original_user_level']
		: null;

	if ( ! peaa_write_raw_site_privileges( $user_id, $restored_caps, $original_level, true ) ) {
		return [
			'ok'    => false,
			'error' => 'No se pudieron escribir los privilegios originales en la base de datos.',
		];
	}

	return [ 'ok' => true ];
}

/**
 * Adquirir un bloqueo atómico para serializar escrituras del historial.
 *
 * @return string|null Token de bloqueo o null si otro proceso lo mantiene.
 */
function peaa_acquire_log_lock(): ?string {
	global $wpdb;

	$token = wp_generate_password( 32, false, false );
	$lock  = [ 'token' => $token, 'created' => time() ];
	$value = maybe_serialize( $lock );
	$name  = 'peaa_action_log_lock';

	// INSERT IGNORE relies on the unique option_name index: only one request wins.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$inserted = $wpdb->query(
		$wpdb->prepare(
			"INSERT IGNORE INTO {$wpdb->options} ( option_name, option_value, autoload ) VALUES ( %s, %s, 'no' )",
			$name,
			$value
		)
	);

	if ( 1 === $inserted ) {
		wp_cache_delete( $name, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		return $token;
	}

	// Recover a stale lock only with compare-and-delete against the exact value read.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$existing_raw = $wpdb->get_var(
		$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $name )
	);
	$existing = maybe_unserialize( $existing_raw );

	if ( is_array( $existing ) && ! empty( $existing['created'] ) && (int) $existing['created'] < ( time() - 300 ) ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$deleted = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				$name,
				$existing_raw
			)
		);

		if ( 1 === $deleted ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
			$inserted = $wpdb->query(
				$wpdb->prepare(
					"INSERT IGNORE INTO {$wpdb->options} ( option_name, option_value, autoload ) VALUES ( %s, %s, 'no' )",
					$name,
					$value
				)
			);
			if ( 1 === $inserted ) {
				wp_cache_delete( $name, 'options' );
				wp_cache_delete( 'alloptions', 'options' );
				wp_cache_delete( 'notoptions', 'options' );
				return $token;
			}
		}
	}

	return null;
}

/**
 * Liberar el bloqueo únicamente si el token pertenece a este proceso.
 */
function peaa_release_log_lock( string $token ): void {
	global $wpdb;

	$name = 'peaa_action_log_lock';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$raw  = $wpdb->get_var(
		$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $name )
	);
	$lock = maybe_unserialize( $raw );

	if ( is_array( $lock ) && isset( $lock['token'] ) && is_string( $lock['token'] ) && hash_equals( $lock['token'], $token ) ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				$name,
				$raw
			)
		);
		wp_cache_delete( $name, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}
}

/**
 * Sustituir una marca de confianza únicamente después de confirmar la
 * remediación que la reemplaza.
 */
function peaa_supersede_trust_state( int $user_id, array &$log, string $action ): void {
	if ( ! in_array( $action, [ 'degrade', 'block', 'delete' ], true ) ) {
		return;
	}
	$changed = false;
	foreach ( $log as $index => $entry ) {
		if (
			is_array( $entry ) &&
			(int) ( $entry['user_id'] ?? 0 ) === $user_id &&
			( $entry['action'] ?? '' ) === 'trust' &&
			empty( $entry['reversed'] ) &&
			empty( $entry['superseded'] )
		) {
			$log[ $index ]['superseded'] = true;
			$changed = true;
		}
	}
	if ( $changed ) {
		$trusted_ids = array_values( array_diff( array_map( 'intval', (array) get_option( 'peaa_trusted_users', [] ) ), [ $user_id ] ) );
		update_option( 'peaa_trusted_users', $trusted_ids );
	}
}

/**
 * Ejecutar una acción de remediación sobre un usuario.
 *
 * @param int    $user_id ID del usuario objetivo.
 * @param string $action  trust | degrade | block | delete | revert.
 * @return array
 */
function peaa_run_action( int $user_id, string $action ): array {
	$allowed = [ 'trust', 'degrade', 'block', 'delete', 'revert' ];

	if ( $user_id <= 0 || ! in_array( $action, $allowed, true ) ) {
		return [ 'ok' => false, 'error' => 'Parámetros o acción no válidos.' ];
	}

	$log_lock = peaa_acquire_log_lock();
	if ( null === $log_lock ) {
		return [ 'ok' => false, 'error' => 'El historial está siendo actualizado por otra operación. Espera unos segundos e inténtalo nuevamente.' ];
	}

	try {
	if ( ! peaa_can_run_action( $user_id, $action ) ) {
		return [ 'ok' => false, 'error' => 'No tienes los permisos específicos necesarios para esta acción.' ];
	}

	$user = get_userdata( $user_id );

	if ( ! $user ) {
		return [ 'ok' => false, 'error' => 'Usuario no encontrado.' ];
	}

	if ( get_current_user_id() === $user_id ) {
		return [ 'ok' => false, 'error' => 'No puedes aplicar esta acción sobre tu propio usuario.' ];
	}

	// La ID 1 se detecta y se muestra en el informe, pero permanece protegida
	// frente a acciones destructivas para evitar un bloqueo accidental del sitio.
	if ( $user_id === 1 ) {
		return [ 'ok' => false, 'error' => 'La cuenta ID 1 está protegida frente a acciones de remediación.' ];
	}

	if ( is_multisite() && is_super_admin( $user_id ) ) {
		return [ 'ok' => false, 'error' => 'Este usuario es superadministrador de red y no puede modificarse desde esta pantalla.' ];
	}

	if ( is_multisite() && in_array( $action, [ 'degrade', 'block' ], true ) ) {
		return [ 'ok' => false, 'error' => 'La remediación de privilegios en esta versión es por sitio. En instalaciones multisitio se deshabilita esta acción para evitar que el usuario conserve privilegios en otros sitios de la red.' ];
	}

	$active = peaa_get_latest_active_log_entry( $user_id );
	$retry_entry_index = null;

	if ( $action !== 'revert' && $active ) {
		$active_action = (string) ( $active['entry']['action'] ?? '' );
		$active_status = (string) ( $active['entry']['status'] ?? 'completed' );

		// Re-running the same interrupted remediation reuses its original snapshot.
		if ( in_array( $active_status, [ 'partial', 'pending' ], true ) && $active_action === $action && in_array( $action, [ 'degrade', 'block' ], true ) ) {
			$retry_entry_index = (int) $active['index'];
		} elseif ( $active_action === 'trust' && in_array( $action, [ 'degrade', 'block', 'delete' ], true ) ) {
			// A trust entry may be superseded, but only after remediation succeeds.
		} else {
			return [ 'ok' => false, 'error' => 'Este usuario ya tiene una acción activa. Reintenta la misma acción si quedó parcial o pendiente, o revierte la acción completada antes de aplicar otra.' ];
		}
	}

	if ( $action === 'revert' ) {
		if ( ! $active ) {
			return [ 'ok' => false, 'error' => 'No hay una acción activa para revertir sobre este usuario.' ];
		}
	} elseif ( null === $retry_entry_index && ! peaa_is_privileged_target( $user_id ) ) {
		return [ 'ok' => false, 'error' => 'El usuario ya no aparece como objetivo con privilegios elevados. Vuelve a escanear antes de actuar.' ];
	}

	$log_key  = 'peaa_action_log';
	$full_log = get_option( $log_key, [] );

	if ( ! is_array( $full_log ) ) {
		$full_log = [];
	}

	$executor = wp_get_current_user()->user_login;


	switch ( $action ) {
		case 'trust':
			$full_log[] = [
				'user_id'       => $user_id,
				'user_login'    => $user->user_login,
				'action'        => 'trust',
				'original_roles'=> array_values( (array) $user->roles ),
				'date'          => current_time( 'Y-m-d H:i:s' ),
				'reversed'      => false,
				'executor'      => $executor,
				'notes'         => 'Marcado como confiable manualmente.',
			];

			update_option( $log_key, $full_log );
			peaa_set_managed_state( $user_id, 'trust' );

			$trusted = array_map( 'intval', (array) get_option( 'peaa_trusted_users', [] ) );
			if ( ! in_array( $user_id, $trusted, true ) ) {
				$trusted[] = $user_id;
				update_option( 'peaa_trusted_users', $trusted );
			}

			return [
				'ok'      => true,
				'message' => sprintf( 'Usuario <strong>%s</strong> marcado como confiable.', esc_html( $user->user_login ) ),
			];

		case 'degrade':
			if ( ! wp_roles()->is_role( 'subscriber' ) ) {
				return [ 'ok' => false, 'error' => 'El rol subscriber no está disponible en esta instalación. No se modificó el usuario.' ];
			}

			if ( null !== $retry_entry_index ) {
				$entry_index = $retry_entry_index;
				$snapshot = $full_log[ $entry_index ];
				$full_log[ $entry_index ]['privileges_committed'] = peaa_log_entry_privileges_committed( $full_log[ $entry_index ] );
				$full_log[ $entry_index ]['status'] = 'pending';
				$full_log[ $entry_index ]['notes'] = 'Reintento de degradación en curso; se conserva la instantánea original.';
			} else {
				$snapshot = peaa_get_user_security_snapshot( $user_id );
				if ( empty( $snapshot['original_caps'] ) && empty( $snapshot['original_roles'] ) && empty( $snapshot['cap_meta_exists'] ) && empty( $snapshot['level_meta_exists'] ) ) {
					return [ 'ok' => false, 'error' => 'No se pudo obtener una instantánea válida de los privilegios originales.' ];
				}
				$entry_index = count( $full_log );
				$full_log[] = array_merge(
					[
						'user_id' => $user_id, 'user_login' => $user->user_login, 'action' => 'degrade',
						'date' => current_time( 'Y-m-d H:i:s' ), 'reversed' => false, 'status' => 'pending', 'privileges_committed' => false,
						'executor' => $executor, 'notes' => 'Privilegios reemplazados por subscriber; sesiones revocadas.',
					],
					$snapshot
				);
			}
			update_option( $log_key, $full_log );

			if ( ! peaa_write_raw_site_privileges( $user_id, [ 'subscriber' => true ], 0, true ) ) {
				$full_log[ $entry_index ]['status'] = 'partial';
				$full_log[ $entry_index ]['notes'] = 'No se pudo confirmar la escritura de los privilegios subscriber.';
				update_option( $log_key, $full_log );
				return [ 'ok' => false, 'error' => 'No se pudieron reemplazar los privilegios del usuario. La instantánea original quedó guardada para permitir la reversión.' ];
			}

			$full_log[ $entry_index ]['privileges_committed'] = true;
			peaa_supersede_trust_state( $user_id, $full_log, 'degrade' );
			peaa_set_managed_state( $user_id, 'degrade', $snapshot );
			update_option( $log_key, $full_log );

			if ( ! peaa_revoke_user_sessions( $user_id ) ) {
				$full_log[ $entry_index ]['status'] = 'partial';
				$full_log[ $entry_index ]['notes'] = 'Privilegios reemplazados, pero la revocación de sesiones no pudo confirmarse.';
				update_option( $log_key, $full_log );
				return [ 'ok' => false, 'error' => 'Los privilegios fueron reemplazados, pero no se pudo confirmar la revocación de sesiones. La acción quedó registrada como parcial y puede revertirse.' ];
			}

			$full_log[ $entry_index ]['status'] = 'completed';
			update_option( $log_key, $full_log );

			return [
				'ok'      => true,
				'message' => sprintf( 'Usuario <strong>%s</strong> degradado a suscriptor. Se reemplazaron sus privilegios y se revocaron las sesiones.', esc_html( $user->user_login ) ),
			];

		case 'block':
			if ( null !== $retry_entry_index ) {
				$entry_index = $retry_entry_index;
				$snapshot = $full_log[ $entry_index ];
				$full_log[ $entry_index ]['privileges_committed'] = peaa_log_entry_privileges_committed( $full_log[ $entry_index ] );
				$full_log[ $entry_index ]['status'] = 'pending';
				$full_log[ $entry_index ]['notes'] = 'Reintento de bloqueo en curso; se conserva la instantánea original.';
			} else {
				$snapshot = peaa_get_user_security_snapshot( $user_id );
				if ( empty( $snapshot['original_caps'] ) && empty( $snapshot['original_roles'] ) && empty( $snapshot['cap_meta_exists'] ) && empty( $snapshot['level_meta_exists'] ) ) {
					return [ 'ok' => false, 'error' => 'No se pudo obtener una instantánea válida de los privilegios originales.' ];
				}
				$entry_index = count( $full_log );
				$full_log[] = array_merge(
					[
						'user_id' => $user_id, 'user_login' => $user->user_login, 'action' => 'block',
						'date' => current_time( 'Y-m-d H:i:s' ), 'reversed' => false, 'status' => 'pending', 'privileges_committed' => false,
						'executor' => $executor, 'notes' => 'Capacidades del sitio retiradas; contraseña, contraseñas de aplicación y sesiones revocadas.',
					],
					$snapshot
				);
			}
			update_option( $log_key, $full_log );

			// The transaction and its COMMIT must succeed before any credential
			// or session operation is attempted.
			if ( ! peaa_clear_site_privileges( $user_id ) ) {
				$full_log[ $entry_index ]['status'] = 'partial';
				$full_log[ $entry_index ]['notes'] = 'No se confirmó el COMMIT de la retirada de privilegios. No se cambiaron contraseñas ni se revocaron credenciales o sesiones.';
				update_option( $log_key, $full_log );
				return [ 'ok' => false, 'error' => 'No se confirmó la retirada transaccional de privilegios. Por seguridad, no se modificaron la contraseña, las contraseñas de aplicación ni las sesiones. Puedes reintentar la operación.' ];
			}

			$full_log[ $entry_index ]['privileges_committed'] = true;
			peaa_supersede_trust_state( $user_id, $full_log, 'block' );
			peaa_set_managed_state( $user_id, 'block', $snapshot );
			update_option( $log_key, $full_log );

			$app_passwords_revoked = peaa_revoke_application_passwords( $user_id );
			$new_password          = wp_generate_password( 64, true, true );
			wp_set_password( $new_password, $user_id );
			$updated_user      = get_userdata( $user_id );
			$password_changed = $updated_user && wp_check_password( $new_password, $updated_user->user_pass, $user_id );
			$sessions_revoked  = peaa_revoke_user_sessions( $user_id );

			if ( ! $app_passwords_revoked || ! $password_changed || ! $sessions_revoked ) {
				$full_log[ $entry_index ]['status'] = 'partial';
				$full_log[ $entry_index ]['notes'] = 'La retirada transaccional de privilegios fue confirmada; al menos una operación posterior de revocación no pudo verificarse.';
				update_option( $log_key, $full_log );
				return [ 'ok' => false, 'error' => 'Los privilegios fueron retirados y confirmados, pero no se pudo verificar toda la revocación posterior de credenciales o sesiones. La acción quedó parcial y requiere revisión.' ];
			}

			$full_log[ $entry_index ]['status'] = 'completed';
			update_option( $log_key, $full_log );

			return [
				'ok'      => true,
				'message' => sprintf( 'Usuario <strong>%s</strong> bloqueado: privilegios del sitio retirados, contraseña cambiada, contraseñas de aplicación y sesiones revocadas.', esc_html( $user->user_login ) ),
			];

		case 'delete':
			require_once ABSPATH . 'wp-admin/includes/user.php';

			$reassign_to = get_current_user_id();
			$snapshot    = peaa_get_user_security_snapshot( $user_id );

			$deleted = wp_delete_user( $user_id, $reassign_to );

			if ( ! $deleted ) {
				return [ 'ok' => false, 'error' => 'WordPress no pudo eliminar el usuario. No se registró la acción como completada.' ];
			}

			$full_log[] = [
				'user_id'        => $user_id,
				'user_login'     => $user->user_login,
				'action'         => 'delete',
				'original_roles' => $snapshot['original_roles'],
				'date'           => current_time( 'Y-m-d H:i:s' ),
				'reversed'       => true,
				'executor'       => $executor,
				'notes'          => sprintf( 'Eliminado. Contenido reasignado al usuario ID %d.', $reassign_to ),
			];

			peaa_supersede_trust_state( $user_id, $full_log, 'delete' );
			update_option( $log_key, $full_log );

			$trusted = array_values(
				array_filter(
					array_map( 'intval', (array) get_option( 'peaa_trusted_users', [] ) ),
					static function ( int $id ) use ( $user_id ): bool {
						return $id !== $user_id;
					}
				)
			);
			update_option( 'peaa_trusted_users', $trusted );

			return [
				'ok'      => true,
				'message' => sprintf( 'Usuario <strong>%s</strong> eliminado permanentemente. Su contenido fue reasignado.', esc_html( $user->user_login ) ),
			];

		case 'revert':
			$entry = $active['entry'];

			if ( ( $entry['action'] ?? '' ) === 'trust' ) {
				$trusted = array_values(
					array_filter(
						array_map( 'intval', (array) get_option( 'peaa_trusted_users', [] ) ),
						static function ( int $id ) use ( $user_id ): bool {
							return $id !== $user_id;
						}
					)
				);
				update_option( 'peaa_trusted_users', $trusted );
				peaa_clear_managed_state( $user_id );

				$full_log[ $active['index'] ]['reversed']      = true;
				$full_log[ $active['index'] ]['reversed_date'] = current_time( 'Y-m-d H:i:s' );
				update_option( $log_key, $full_log );

				return [
					'ok'      => true,
					'message' => sprintf( 'Usuario <strong>%s</strong> retirado de la lista de confiables.', esc_html( $user->user_login ) ),
				];
			}

			$restore = peaa_restore_user_security_snapshot( $user_id, $entry );

			if ( empty( $restore['ok'] ) ) {
				return [ 'ok' => false, 'error' => $restore['error'] ];
			}

			$full_log[ $active['index'] ]['reversed']      = true;
			$full_log[ $active['index'] ]['reversed_date'] = current_time( 'Y-m-d H:i:s' );
			update_option( $log_key, $full_log );
			peaa_clear_managed_state( $user_id );

			$note = ( ( $entry['action'] ?? '' ) === 'block' )
				? ' La contraseña anterior y las contraseñas de aplicación no se restauran; el usuario deberá establecer una nueva contraseña.'
				: ' Las sesiones anteriores fueron revocadas y deberá iniciar sesión nuevamente.';

			return [
				'ok'      => true,
				'message' => sprintf(
					'Privilegios originales de <strong>%s</strong> restaurados desde la instantánea registrada.%s',
					esc_html( $user->user_login ),
					esc_html( $note )
				),
			];
	}

	return [ 'ok' => false, 'error' => 'Acción no ejecutada.' ];
	} finally {
		peaa_release_log_lock( $log_lock );
	}
}

/**
 * Obtener la acción activa de un usuario para la interfaz.
 */
function peaa_get_active_action( int $user_id ): ?array {
	$active = peaa_get_latest_active_log_entry( $user_id );

	if ( $active ) {
		return $active['entry'];
	}

	return peaa_get_managed_state( $user_id );
}

/**
 * Comprobar si un usuario está marcado como confiable.
 */
function peaa_is_trusted( int $user_id ): bool {
	$active = peaa_get_latest_active_log_entry( $user_id );
	if ( $active ) {
		return ( $active['entry']['action'] ?? '' ) === 'trust';
	}

	$log = get_option( 'peaa_action_log', [] );
	if ( is_array( $log ) ) {
		foreach ( $log as $entry ) {
			if (
				is_array( $entry ) &&
				(int) ( $entry['user_id'] ?? 0 ) === $user_id &&
				( $entry['action'] ?? '' ) === 'trust' &&
				( ! empty( $entry['reversed'] ) || ! empty( $entry['superseded'] ) )
			) {
				return false;
			}
		}
	}

	$state = peaa_get_managed_state( $user_id );
	if ( $state ) {
		return ( $state['action'] ?? '' ) === 'trust';
	}
	$trusted = array_map( 'intval', (array) get_option( 'peaa_trusted_users', [] ) );
	return in_array( $user_id, $trusted, true );
}
