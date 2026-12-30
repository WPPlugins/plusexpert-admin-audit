<?php
/**
 * ajax.php — Handlers AJAX.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Ejecutar una acción de remediación sobre un usuario.
 */
function peaa_ajax_run_action(): void {
	if ( ! check_ajax_referer( 'peaa_action', 'nonce', false ) ) {
		wp_send_json_error(
			[ 'message' => 'Verificación de seguridad fallida. Recarga la página.' ],
			403
		);
	}

	if ( ! peaa_current_user_can_audit() ) {
		wp_send_json_error( [ 'message' => 'No tienes permisos para ejecutar esta acción.' ], 403 );
	}

	$user_id = ( isset( $_POST['user_id'] ) && is_scalar( $_POST['user_id'] ) )
		? absint( wp_unslash( $_POST['user_id'] ) )
		: 0;

	$action = ( isset( $_POST['user_action'] ) && is_scalar( $_POST['user_action'] ) )
		? sanitize_key( wp_unslash( $_POST['user_action'] ) )
		: '';

	$allowed = [ 'trust', 'degrade', 'block', 'delete', 'revert' ];

	if ( $user_id <= 0 || ! in_array( $action, $allowed, true ) ) {
		wp_send_json_error( [ 'message' => 'Parámetros incompletos o acción no válida.' ], 400 );
	}

	if ( ! peaa_can_run_action( $user_id, $action ) ) {
		wp_send_json_error(
			[ 'message' => 'No tienes las capacidades específicas necesarias para esta acción sobre el usuario seleccionado.' ],
			403
		);
	}

	$result = peaa_run_action( $user_id, $action );
	peaa_trim_log();

	if ( ! empty( $result['ok'] ) ) {
		wp_send_json_success(
			[
				'message' => $result['message'],
				'user_id' => $user_id,
				'action'  => $action,
			]
		);
	}

	wp_send_json_error(
		[ 'message' => $result['error'] ?? 'Error desconocido.' ],
		400
	);
}

/**
 * Ejecutar escaneo y devolver HTML renderizado para refrescar el panel.
 */
function peaa_ajax_scan(): void {
	if ( ! check_ajax_referer( 'peaa_action', 'nonce', false ) ) {
		wp_send_json_error( [ 'message' => 'Verificación de seguridad fallida.' ], 403 );
	}

	if ( ! peaa_current_user_can_audit() ) {
		wp_send_json_error( [ 'message' => 'Sin permisos.' ], 403 );
	}

	$data     = peaa_scan();
	$site_status = peaa_get_site_status();

	ob_start();
	peaa_render_results( $data, $site_status );
	$html = ob_get_clean();

	wp_send_json_success(
		[
			'html'    => $html,
			'ts'      => current_time( 'd/m/Y H:i:s' ),
			'summary' => array_merge( $data['summary'], [ 'site_status_recommendations' => count( array_filter( $site_status, static function ( array $item ): bool { return ( $item['status'] ?? '' ) === 'recommendation'; } ) ) ] ),
		]
	);
}
