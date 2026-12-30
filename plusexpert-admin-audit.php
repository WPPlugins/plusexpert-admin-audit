<?php
/**
 * Plugin Name:       PlusExpert Admin Audit
 * Plugin URI:        https://plusexpert.cl/admin-audit/
 * Description:       Audit administrator accounts, elevated capabilities and suspicious WordPress access.
 * Version: 1.10.18
 * Author:            PlusExpert
 * Author URI:        https://plusexpert.cl
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       plusexpert-admin-audit
 * Domain Path:       /languages
 * Requires at least: 6.0
 * Requires PHP:      7.4
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PEAA_VERSION',     '1.10.18' );
define( 'PEAA_DIR',         plugin_dir_path( __FILE__ ) );
define( 'PEAA_URL',         plugin_dir_url( __FILE__ ) );
define( 'PEAA_SLUG',        'plusexpert-admin-audit' );
define( 'PEXP_ROOT_SLUG',   'plusexpert' );
define( 'PEAA_PRO_URL',    'https://plusexpert.cl/admin-audit/' );

// ── Módulos core (lógica sin cambios) ────────────────────────────────────────
require_once PEAA_DIR . 'includes/detector.php';
require_once PEAA_DIR . 'includes/actions.php';
require_once PEAA_DIR . 'includes/log.php';
require_once PEAA_DIR . 'includes/site-status.php';

// ── Panel de administración ───────────────────────────────────────────────────
require_once PEAA_DIR . 'admin/menu.php';
require_once PEAA_DIR . 'admin/page-dashboard.php';
require_once PEAA_DIR . 'admin/page-log.php';
require_once PEAA_DIR . 'admin/page-pro.php';
require_once PEAA_DIR . 'admin/ajax.php';

/**
 * Inicializar el plugin.
 */
function peaa_init(): void {
    add_action( 'admin_menu',            'peaa_register_menu' );
    add_action( 'admin_enqueue_scripts', 'peaa_enqueue_assets' );

    add_action( 'wp_ajax_peaa_run_action', 'peaa_ajax_run_action' );
    add_action( 'wp_ajax_peaa_do_scan',    'peaa_ajax_scan' );

    peaa_maybe_migrate_persistent_states();
    peaa_maybe_migrate_option_autoload();
}
add_action( 'plugins_loaded', 'peaa_init' );

/**
 * Confirmar que el usuario existe y, en multisite, pertenece al sitio actual.
 */
function peaa_migration_user_exists( int $user_id ): bool {
    if ( $user_id <= 0 || ! get_userdata( $user_id ) ) {
        return false;
    }
    if ( is_multisite() && function_exists( 'is_user_member_of_blog' ) && ! is_user_member_of_blog( $user_id ) ) {
        return false;
    }
    return true;
}

/**
 * Migrar estados legacy desde options/log hacia user_meta persistente.
 */
function peaa_maybe_migrate_persistent_states(): void {
    if ( get_option( 'peaa_persistent_state_version' ) === PEAA_VERSION ) {
        return;
    }

    $log = get_option( 'peaa_action_log', [] );
    $log = is_array( $log ) ? $log : [];
    $latest_states = [];
    $seen_users    = [];
    $unsuperseded_trust_users = [];

    // The log is authoritative. A superseded or reversed entry must never
    // recreate a trust marker from an older legacy option.
    foreach ( $log as $entry ) {
        if ( ! is_array( $entry ) || empty( $entry['user_id'] ) ) {
            continue;
        }
        $user_id = absint( $entry['user_id'] );
        if ( $user_id <= 0 || ! in_array( ( $entry['action'] ?? '' ), [ 'trust', 'degrade', 'block' ], true ) ) {
            continue;
        }
        $seen_users[ $user_id ] = true;
        if ( ( $entry['action'] ?? '' ) === 'trust' && empty( $entry['reversed'] ) && empty( $entry['superseded'] ) ) {
            $unsuperseded_trust_users[ $user_id ] = true;
        }
        // Match peaa_get_latest_active_log_entry(): reversed/superseded rows
        // are skipped, allowing an older still-active entry to remain current.
        if ( ! empty( $entry['reversed'] ) || ! empty( $entry['superseded'] ) ) {
            continue;
        }
        $latest_states[ $user_id ] = $entry;
    }

    // Apply only the latest non-reversed, non-superseded state for an
    // existing user. Never call update_user_meta() for a deleted account.
    foreach ( $latest_states as $user_id => $entry ) {
        if ( ! peaa_migration_user_exists( (int) $user_id ) ) {
            continue;
        }
        $action = (string) $entry['action'];
        update_user_meta( (int) $user_id, 'peaa_managed_status', $action );
        update_user_meta( (int) $user_id, 'peaa_last_action', $action );
        if ( ! empty( $entry['date'] ) ) {
            update_user_meta( (int) $user_id, 'peaa_action_date', (string) $entry['date'] );
        }
        if ( ! empty( $entry['executor'] ) ) {
            update_user_meta( (int) $user_id, 'peaa_executor', (string) $entry['executor'] );
        }
        foreach ( [ 'original_roles', 'original_caps', 'original_user_level' ] as $key ) {
            if ( array_key_exists( $key, $entry ) && ( is_array( $entry[ $key ] ) || 'original_user_level' === $key ) ) {
                update_user_meta( (int) $user_id, 'peaa_' . $key, $entry[ $key ] );
            }
        }
    }

    // Clear stale metadata for logged users whose last relevant entry is
    // reversed/superseded. This prevents an older trust/block marker surviving
    // a migration after its authoritative history was invalidated.
    foreach ( array_keys( $seen_users ) as $logged_user_id ) {
        if ( isset( $latest_states[ $logged_user_id ] ) || ! peaa_migration_user_exists( (int) $logged_user_id ) ) {
            continue;
        }
        foreach ( [ 'peaa_managed_status', 'peaa_last_action', 'peaa_action_date', 'peaa_executor', 'peaa_original_roles', 'peaa_original_caps', 'peaa_original_user_level' ] as $meta_key ) {
            delete_user_meta( (int) $logged_user_id, $meta_key );
        }
    }

    // Legacy trust option is used only for users absent from the action log.
    // Any logged trust (including superseded/reversed trust) blocks resurrection.
    $trusted = get_option( 'peaa_trusted_users', [] );
    $trusted = array_values( array_filter( array_map( 'absint', (array) $trusted ), static function ( $legacy_user_id ) use ( $seen_users, $unsuperseded_trust_users ) {
        return ! isset( $seen_users[ $legacy_user_id ] ) || isset( $unsuperseded_trust_users[ $legacy_user_id ] );
    } ) );
    update_option( 'peaa_trusted_users', $trusted );
    foreach ( $trusted as $legacy_user_id ) {
        $legacy_user_id = absint( $legacy_user_id );
        if ( $legacy_user_id <= 0 || isset( $seen_users[ $legacy_user_id ] ) || ! peaa_migration_user_exists( $legacy_user_id ) ) {
            continue;
        }
        $existing = get_user_meta( $legacy_user_id, 'peaa_managed_status', true );
        if ( empty( $existing ) ) {
            update_user_meta( $legacy_user_id, 'peaa_managed_status', 'trust' );
            update_user_meta( $legacy_user_id, 'peaa_last_action', 'trust' );
        }
    }

    update_option( 'peaa_persistent_state_version', PEAA_VERSION );
}


/**
 * Mantener el historial fuera de alloptions también en instalaciones actualizadas.
 * wp_set_option_autoload_values() está disponible desde WordPress 6.4.
 */
function peaa_maybe_migrate_option_autoload(): void {
	if ( get_option( 'peaa_autoload_migration_1103' ) ) {
		return;
	}

	global $wpdb;
	$option_names = [ 'peaa_action_log', 'peaa_action_log_lock' ];
	$success = true;

	if ( function_exists( 'wp_set_option_autoload_values' ) ) {
		wp_set_option_autoload_values( [ 'peaa_action_log' => false, 'peaa_action_log_lock' => false ] );
	} else {
		// WordPress 6.0–6.3: update only existing rows; never create either option.
		foreach ( $option_names as $option_name ) {
			$wpdb->last_error = '';
			$exists = $wpdb->get_var( $wpdb->prepare( "SELECT option_id FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $option_name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- On WordPress 6.0-6.3 the options API cannot change only autoload; inspect the existing row directly so the migration never creates a missing option.
			if ( ! empty( $wpdb->last_error ) ) {
				$success = false;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Update only the autoload column while preserving the existing option value on older WordPress versions.
			if ( null !== $exists && false === $wpdb->update(
				$wpdb->options,
				[ 'autoload' => 'no' ],
				[ 'option_name' => $option_name ],
				[ '%s' ],
				[ '%s' ]
			) ) {
				$success = false;
			}
		}
	}

	// Verify persisted values before setting the migration marker. Missing rows are fine.
	foreach ( $option_names as $option_name ) {
		$wpdb->last_error = '';
		$autoload = $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $option_name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read persisted autoload state directly, bypassing the options cache, before marking the migration complete.
		if ( ! empty( $wpdb->last_error ) ) {
			$success = false;
		}
		if ( null !== $autoload && ! in_array( strtolower( (string) $autoload ), [ 'no', 'off', 'auto-off' ], true ) ) {
			$success = false;
		}
	}

	foreach ( $option_names as $option_name ) {
		wp_cache_delete( $option_name, 'options' );
	}
	wp_cache_delete( 'alloptions', 'options' );
	wp_cache_delete( 'notoptions', 'options' );

	if ( $success ) {
		add_option( 'peaa_autoload_migration_1103', 1, '', false );
	}
}

/**
 * Registrar assets solo en las páginas del plugin.
 */
function peaa_enqueue_assets( string $hook ): void {
    if ( strpos( $hook, PEAA_SLUG ) === false && $hook !== 'toplevel_page_' . PEXP_ROOT_SLUG ) {
        return;
    }

    wp_enqueue_style(
        'peaa-style',
        PEAA_URL . 'assets/style.css',
        [],
        PEAA_VERSION
    );

    wp_enqueue_script(
        'peaa-script',
        PEAA_URL . 'assets/script.js',
        [ 'jquery' ],
        PEAA_VERSION,
        true
    );

    wp_localize_script( 'peaa-script', 'peaaConfig', [
        'ajaxUrl' => admin_url( 'admin-ajax.php' ),
        'nonce'   => wp_create_nonce( 'peaa_action' ),
        'i18n'    => [
            'confirm_block'   => '¿Confirmas que deseas bloquear este usuario? Se revocará su acceso de inmediato.',
            'confirm_degrade' => '¿Confirmas que deseas degradar este usuario a suscriptor?',
            'confirm_delete'  => '¿Confirmas que deseas ELIMINAR este usuario? Esta acción no se puede deshacer.',
            'confirm_revert'  => '¿Confirmas que deseas revertir la última acción sobre este usuario?',
            'confirm_trust'   => '¿Confirmas que deseas marcar este usuario como confiable?',
            'loading'         => 'Aplicando…',
            'error_generic'   => 'Ocurrió un error. Inténtalo de nuevo.',
            'scan_step1'      => 'Revisando el estado general del sitio…',
            'scan_step2'      => 'Leyendo usuarios de la base de datos…',
            'scan_step3'      => 'Comparando capacidades y roles…',
            'scan_step4'      => 'Detectando inconsistencias…',
            'scan_step5'      => 'Preparando resultados…',
            'scan_done_clean' => 'Escaneo completado: no se detectaron indicadores que requieran atención.',
            'scan_done_warn'  => 'Escaneo completado: se encontraron elementos que conviene revisar.',
        ],
    ] );
}

function peaa_menu_styles(): void {
    ?>
    <style id="peaa-menu-styles">
        #adminmenu #toplevel_page_plusexpert .wp-submenu a[href="admin.php?page=<?php echo esc_attr( PEXP_ROOT_SLUG ); ?>"] {
            display: none !important;
        }
    </style>
    <?php
}

add_action( 'admin_head', 'peaa_menu_styles' );

register_activation_hook( __FILE__, function (): void {
    // El historial puede crecer; evitar cargarlo en cada petición pública.
    add_option( 'peaa_action_log', [], '', false );
    add_option( 'peaa_trusted_users', [], '', false );
} );


