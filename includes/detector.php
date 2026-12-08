<?php
/**
 * detector.php — Detección de administradores y privilegios elevados.
 *
 * La inspección de privilegios se basa en usermeta consultado directamente
 * mediante $wpdb. No depende de get_users() ni de user_can() para descubrir
 * cuentas con privilegios elevados.
 *
 * Direct database queries are intentional and required for security:
 * WordPress user APIs (get_users, user_can, get_user_meta) can be filtered
 * or intercepted by malware. This plugin must read raw privilege data.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Deserializar metadatos de privilegios sin permitir instanciación de clases.
 *
 * @param mixed $value Valor almacenado en usermeta.
 * @return mixed
 */
function peaa_safe_unserialize( $value ) {
	if ( ! is_string( $value ) || ! is_serialized( $value ) ) {
		return $value;
	}

	$decoded = @unserialize( trim( $value ), [ 'allowed_classes' => false ] );

	return false === $decoded && 'b:0;' !== trim( $value ) ? null : $decoded;
}

/**
 * Obtener la clave de metadatos de capacidades del sitio actual.
 */
function peaa_get_capabilities_meta_key(): string {
	global $wpdb;
	return $wpdb->get_blog_prefix( get_current_blog_id() ) . 'capabilities';
}

/**
 * Obtener la clave de metadatos del nivel de usuario del sitio actual.
 */
function peaa_get_user_level_meta_key(): string {
	global $wpdb;
	return $wpdb->get_blog_prefix( get_current_blog_id() ) . 'user_level';
}

/**
 * Lista de capacidades que conceden privilegios administrativos sensibles.
 *
 * @return string[]
 */
function peaa_get_sensitive_capabilities(): array {
	return [
		'manage_options',
		'edit_users',
		'create_users',
		'delete_users',
		'promote_users',
		'install_plugins',
		'activate_plugins',
		'update_plugins',
		'delete_plugins',
		'edit_plugins',
		'install_themes',
		'edit_themes',
		'delete_themes',
		'update_themes',
		'manage_network',
		'manage_sites',
		'manage_network_users',
		'manage_network_plugins',
		'manage_network_themes',
	];
}

/**
 * Leer directamente desde la base de datos las capacidades de un usuario.
 *
 * @param int $user_id ID del usuario.
 * @return array{caps: array, user_level: int|null, cap_meta_exists: bool, level_meta_exists: bool}
 */
function peaa_get_raw_user_privileges( int $user_id ): array {
	global $wpdb;

	$cap_key   = peaa_get_capabilities_meta_key();
	$level_key = peaa_get_user_level_meta_key();

	$wpdb->last_error = '';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT meta_key, meta_value
			FROM {$wpdb->usermeta}
			WHERE user_id = %d
			AND meta_key IN ( %s, %s )",
			$user_id,
			$cap_key,
			$level_key
		)
	);

	$data = [
		'caps'              => [],
		'user_level'        => null,
		'cap_meta_exists'   => false,
		'level_meta_exists' => false,
	];

	foreach ( (array) $rows as $row ) {
		if ( $row->meta_key === $cap_key ) {
			$value = peaa_safe_unserialize( $row->meta_value );
			$data['caps'] = is_array( $value ) ? $value : [];
			$data['cap_meta_exists'] = true;
		} elseif ( $row->meta_key === $level_key ) {
			$data['user_level'] = is_numeric( $row->meta_value ) ? (int) $row->meta_value : null;
			$data['level_meta_exists'] = true;
		}
	}

	return $data;
}

/**
 * Obtener usuarios con datos de privilegios mediante SQL directo.
 *
 * @return array<int,array>
 */
function peaa_get_raw_privilege_users(): array {
	global $wpdb;

	$cap_key   = peaa_get_capabilities_meta_key();
	$level_key = peaa_get_user_level_meta_key();

	$wpdb->last_error = '';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT u.ID, u.user_login, u.user_email, u.user_registered,
				m.meta_key, m.meta_value
			FROM {$wpdb->users} AS u
			INNER JOIN {$wpdb->usermeta} AS m ON m.user_id = u.ID
			WHERE m.meta_key IN ( %s, %s )
			ORDER BY u.ID ASC",
			$cap_key,
			$level_key
		)
	);

	if ( $rows === null && ! empty( $wpdb->last_error ) ) {
		$GLOBALS['peaa_scan_db_error'] = (string) $wpdb->last_error;
		return [];
	}
	if ( $rows === null ) {
		$rows = [];
	}

	$users = [];

	foreach ( (array) $rows as $row ) {
		$user_id = (int) $row->ID;

		if ( ! isset( $users[ $user_id ] ) ) {
			$users[ $user_id ] = [
				'id'             => $user_id,
				'login'          => (string) $row->user_login,
				'email'          => (string) $row->user_email,
				'registered'     => (string) $row->user_registered,
				'caps'           => [],
				'user_level'     => null,
				'cap_key'        => $cap_key,
				'cap_meta_exists'=> false,
				'level_meta_exists' => false,
			];
		}

		if ( $row->meta_key === $cap_key ) {
			$caps = peaa_safe_unserialize( $row->meta_value );
			$users[ $user_id ]['caps'] = is_array( $caps ) ? $caps : [];
			$users[ $user_id ]['cap_meta_exists'] = true;
		} elseif ( $row->meta_key === $level_key ) {
			$users[ $user_id ]['user_level'] = is_numeric( $row->meta_value )
				? (int) $row->meta_value
				: null;
			$users[ $user_id ]['level_meta_exists'] = true;
		}
	}

	return $users;
}

/**
 * Leer las definiciones de roles directamente desde la opción de la base de datos.
 * Esto evita depender de filtros de options al evaluar privilegios efectivos.
 *
 * @return array<string,array>
 */
function peaa_get_raw_role_definitions(): array {
	global $wpdb;

	static $roles = null;

	if ( null !== $roles ) {
		return $roles;
	}

	$option_name = $wpdb->get_blog_prefix( get_current_blog_id() ) . 'user_roles';
	$wpdb->last_error = '';

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Direct DB query intentional: must bypass potential malware filters on get_users()/user_can()/get_user_meta().
	$value = $wpdb->get_var(
		$wpdb->prepare(
			"SELECT option_value
			FROM {$wpdb->options}
			WHERE option_name = %s
			LIMIT 1",
			$option_name
		)
	);

	if ( null === $value ) {
		$GLOBALS['peaa_scan_db_error'] = ! empty( $wpdb->last_error )
			? (string) $wpdb->last_error
			: 'The site role definitions option could not be found.';
		$roles = [];
		return $roles;
	}

	$decoded = peaa_safe_unserialize( $value );
	if ( ! is_array( $decoded ) ) {
		$GLOBALS['peaa_scan_db_error'] = 'The site role definitions option is invalid.';
		$roles = [];
		return $roles;
	}

	$roles = $decoded;

	return $roles;
}

/**
 * Determinar si una cuenta posee privilegios elevados en los metadatos del sitio.
 *
 * @param array $record Registro de usuario devuelto por peaa_get_raw_privilege_users().
 * @return array{elevated: bool, reasons: string[], sensitive_caps: string[], roles: string[]}
 */
function peaa_classify_raw_privileges( array $record ): array {
	$caps          = isset( $record['caps'] ) && is_array( $record['caps'] ) ? $record['caps'] : [];
	$sensitive     = peaa_get_sensitive_capabilities();
	$direct_caps   = [];
	$role_caps     = [];
	$assigned_roles = [];
	$role_defs     = peaa_get_raw_role_definitions();

	foreach ( $caps as $capability => $granted ) {
		if ( ! is_string( $capability ) || ! $granted ) {
			continue;
		}

		if ( isset( $role_defs[ $capability ] ) ) {
			$assigned_roles[] = $capability;
			$role_capabilities = isset( $role_defs[ $capability ]['capabilities'] )
				? (array) $role_defs[ $capability ]['capabilities']
				: [];

			foreach ( $role_capabilities as $role_capability => $role_granted ) {
				if ( $role_granted && in_array( $role_capability, $sensitive, true ) ) {
					$role_caps[] = $role_capability;
				}
			}
		} elseif ( in_array( $capability, $sensitive, true ) ) {
			$direct_caps[] = $capability;
		}
	}

	$has_admin_role = ! empty( $caps['administrator'] );
	$reasons = [];

	if ( $has_admin_role ) {
		$reasons[] = 'administrator_role';
	}

	if ( ! empty( $direct_caps ) ) {
		$reasons[] = 'direct_sensitive_capability';
	}

	if ( ! empty( $role_caps ) ) {
		$reasons[] = 'role_grants_sensitive_capability';
	}

	$legacy_level_marker = isset( $record['user_level'] ) && (int) $record['user_level'] >= 10;
	if ( $legacy_level_marker ) {
		$reasons[] = 'user_level_10_legacy_marker';
	}

	$all_sensitive = array_values( array_unique( array_merge( $direct_caps, $role_caps ) ) );

	return [
		// user_level is legacy metadata and does not grant capabilities on modern WordPress.
		// Keep it visible as an indicator, but do not classify it as effective privilege alone.
		'elevated'             => $has_admin_role || ! empty( $direct_caps ) || ! empty( $role_caps ),
		'legacy_level_marker'  => $legacy_level_marker,
		'reasons'              => array_values( array_unique( $reasons ) ),
		'sensitive_caps'       => $all_sensitive,
		'direct_sensitive_caps'=> array_values( array_unique( $direct_caps ) ),
		'role_sensitive_caps'  => array_values( array_unique( $role_caps ) ),
		'roles'                => array_values( array_unique( $assigned_roles ) ),
	];
}
/**
 * Comprobar una capacidad efectiva usando los metadatos y roles almacenados
 * directamente en la base de datos, sin pasar por user_has_cap.
 */
function peaa_user_has_raw_capability( int $user_id, string $capability ): bool {
	if ( $user_id <= 0 || '' === $capability ) {
		return false;
	}

	if ( is_multisite() && is_super_admin( $user_id ) ) {
		return true;
	}

	$record = peaa_get_raw_user_privileges( $user_id );
	$caps   = isset( $record['caps'] ) && is_array( $record['caps'] ) ? $record['caps'] : [];

	if ( ! empty( $caps[ $capability ] ) ) {
		return true;
	}

	$role_definitions = peaa_get_raw_role_definitions();

	foreach ( $caps as $role => $assigned ) {
		if ( ! is_string( $role ) || ! $assigned || empty( $role_definitions[ $role ]['capabilities'] ) ) {
			continue;
		}

		$role_caps = (array) $role_definitions[ $role ]['capabilities'];
		if ( ! empty( $role_caps[ $capability ] ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Comprobar el permiso base del panel combinando la API de WordPress con
 * la definición persistida de capacidades del usuario actual.
 */
function peaa_current_user_can_audit(): bool {
	$user_id = get_current_user_id();

	return $user_id > 0
		&& current_user_can( 'manage_options' )
		&& peaa_user_has_raw_capability( $user_id, 'manage_options' );
}

/**
 * Comprobar por SQL si un usuario es un objetivo con privilegios elevados.
 * Se utiliza como barrera adicional antes de las acciones de remediación.
 */
function peaa_is_privileged_target( int $user_id ): bool {
	if ( $user_id <= 0 ) {
		return false;
	}

	$record = peaa_get_raw_user_privileges( $user_id );
	$class  = peaa_classify_raw_privileges( $record );

	return (bool) $class['elevated'];
}

/**
 * Punto de entrada principal del detector.
 */
function peaa_scan(): array {
	$GLOBALS['peaa_scan_db_error'] = '';
	peaa_get_raw_role_definitions();
	$raw_users = peaa_get_raw_privilege_users();
	$db_scan    = peaa_scan_db( $raw_users );
	$hidden     = peaa_scan_hidden_admins( $raw_users );
	$managed_ids = peaa_get_managed_user_ids();

	$pending_suspicious = array_filter(
		$db_scan['suspicious_admins'],
		static function ( array $item ) use ( $managed_ids ): bool {
			return ! in_array( (int) $item['id'], $managed_ids, true );
		}
	);

	return [
		'admins_detected'    => array_values( $db_scan['admins_detected'] ),
		'suspicious_admins'  => array_values( $db_scan['suspicious_admins'] ),
		'pending_suspicious' => array_values( $pending_suspicious ),
		'hidden_admins'      => $hidden,
		'admin_default'      => $db_scan['summary']['default_admin_present'],
		'managed_ids'        => $managed_ids,
		'summary'            => [
			'total_admins'        => count( $db_scan['admins_detected'] ),
			'total_suspicious'    => count( $db_scan['suspicious_admins'] ),
			'pending_suspicious'  => count( $pending_suspicious ),
			'hidden_count'        => count( $hidden ),
			'admin_login_exists'  => $db_scan['summary']['default_admin_present'],
			'notes'               => $db_scan['summary']['notes'],
			'database_error'      => ! empty( $db_scan['summary']['database_error'] ),
		],
	];
}

/**
 * Escanear la base de datos sin depender de la API de usuarios de WordPress.
 *
 * Detecta roles administrator, capacidades sensibles asignadas directamente
 * y user_level >= 10. No aplica un límite fijo de resultados.
 */
function peaa_scan_db( ?array $raw_users = null ): array {
	$admins_detected   = [];
	$suspicious_admins = [];
	$default_admin     = false;
	$raw_users         = null === $raw_users ? peaa_get_raw_privilege_users() : $raw_users;

	foreach ( $raw_users as $record ) {
		$class = peaa_classify_raw_privileges( $record );

		if ( ! $class['elevated'] ) {
			// A legacy user_level >= 10 without granted capabilities is informational only.
			// It must not create an actionable suspect or be presented as effective access.
			continue;
		}

		if ( $record['login'] === 'admin' ) {
			$default_admin = true;
		}

		$user = get_userdata( (int) $record['id'] );

		$admin_data = [
			'id'             => (int) $record['id'],
			'login'          => $record['login'],
			'email'          => $record['email'],
			'registered'     => $record['registered'],
			'cap_key'        => $record['cap_key'],
			'display_name'   => $user ? $user->display_name : $record['login'],
			'roles_detected' => $class['roles'],
			'sensitive_caps' => $class['sensitive_caps'],
			'user_level'     => $record['user_level'],
			'privilege_reasons' => $class['reasons'],
		];

		$admins_detected[] = $admin_data;

		// La ID 1 se sigue auditando. Su protección se aplica en remediación,
		// no ocultándola del resultado del escaneo.
		$reasons = peaa_apply_heuristics( (object) $record );

		$is_admin_role = in_array( 'administrator', $class['roles'], true );
		if (
			! empty( $reasons ) ||
			! empty( $class['direct_sensitive_caps'] ) ||
			( ! $is_admin_role && ! empty( $class['role_sensitive_caps'] ) ) ||
			! $is_admin_role
		) {
			$suspicious_admins[] = array_merge(
				$admin_data,
				[ 'reasons' => array_values( array_unique( array_merge( $reasons, $class['reasons'] ) ) ) ]
			);
		}
	}

	return [
		'admins_detected'   => $admins_detected,
		'suspicious_admins' => $suspicious_admins,
		'summary'           => [
			'total_admins_detected'   => count( $admins_detected ),
			'total_suspicious_admins' => count( $suspicious_admins ),
			'default_admin_present'   => $default_admin,
			'notes'                   => ! empty( $GLOBALS['peaa_scan_db_error'] ) ? 'database_error' : '',
			'database_error'          => ! empty( $GLOBALS['peaa_scan_db_error'] ),
		],
	];
}

/**
 * Heurísticas adicionales. Son indicadores para revisión, no pruebas concluyentes.
 */
function peaa_apply_heuristics( object $row ): array {
	$reasons = [];

	if ( preg_match( '/wpcron|backup|support|adm\b|administrator|root|sys\b|test\b/i', (string) $row->login ) ) {
		$reasons[] = 'login_pattern_suspicious';
	}

	if (
		preg_match( '/[a-f0-9]{10,}/i', (string) $row->login ) ||
		( strlen( (string) $row->login ) > 18 &&
			preg_match( '/[0-9]/', (string) $row->login ) &&
			preg_match( '/[a-zA-Z]/', (string) $row->login ) )
	) {
		$reasons[] = 'login_looks_random_hash';
	}

	$registered = strtotime( (string) $row->registered );
	if ( $registered && $registered > ( time() - ( 30 * DAY_IN_SECONDS ) ) ) {
		$reasons[] = 'registered_recent';
	}

	return $reasons;
}

/**
 * Detectar privilegios inconsistentes mediante las capacidades guardadas en SQL.
 *
 * No utiliza get_users() ni user_can(), y recorre todos los usuarios devueltos
 * por la consulta sin un límite artificial.
 */
function peaa_scan_hidden_admins( ?array $raw_users = null ): array {
	$hidden      = [];
	$role_definitions = peaa_get_raw_role_definitions();
	$admin_caps = isset( $role_definitions['administrator']['capabilities'] )
		? (array) $role_definitions['administrator']['capabilities']
		: [];
	$raw_users   = null === $raw_users ? peaa_get_raw_privilege_users() : $raw_users;
	$required = [ 'manage_options', 'edit_users', 'promote_users' ];
	if ( ! is_multisite() ) {
		$required[] = 'activate_plugins';
		$required[] = 'install_plugins';
	}

	foreach ( $raw_users as $record ) {
		$caps       = (array) $record['caps'];
		$has_admin  = ! empty( $caps['administrator'] );
		$classification = peaa_classify_raw_privileges( $record );

		if ( $has_admin ) {
			$missing = [];

			foreach ( $required as $capability ) {
				if ( empty( $admin_caps[ $capability ] ) ) {
					$missing[] = $capability;
				}
			}

			if ( ! empty( $missing ) ) {
				$hidden[] = [
					'id'    => (int) $record['id'],
					'login' => $record['login'],
					'issue' => 'admin_role_definition_incomplete',
					'label' => 'El rol administrador no contiene todas las capacidades estándar: ' . implode( ', ', $missing ),
				];
			}
		}

		if ( ! $has_admin && ! empty( $classification['sensitive_caps'] ) ) {
			$hidden[] = [
				'id'    => (int) $record['id'],
				'login' => $record['login'],
				'issue' => 'privileges_without_admin_role',
				'label' => 'Tiene capacidades administrativas o user_level 10 sin rol administrator',
			];
		}
	}

	return $hidden;
}

/**
 * Etiquetas legibles para las razones de sospecha.
 */
function peaa_reason_label( string $reason ): string {
	$labels = [
		'login_pattern_suspicious'          => 'Login con patrón sospechoso',
		'login_looks_random_hash'           => 'Login parece hash generado automáticamente',
		'registered_recent'                 => 'Registrado hace menos de 30 días',
		'admin_without_standard_caps'       => 'Sin capacidades estándar',
		'inconsistent_role_definition'      => 'Definición de rol inconsistente',
		'manage_options_without_admin_role' => 'manage_options sin rol admin',
		'administrator_role'                => 'Rol administrator asignado',
		'direct_sensitive_capability'       => 'Capacidad administrativa asignada directamente',
		'role_grants_sensitive_capability'  => 'El rol asignado concede capacidades administrativas',
		'user_level_10'                     => 'Nivel de usuario 10 o superior',
		'user_level_10_legacy_marker'       => 'Marcador legacy user_level 10 o superior (requiere revisión de capacidades efectivas)',
	];

	return $labels[ $reason ] ?? $reason;
}
