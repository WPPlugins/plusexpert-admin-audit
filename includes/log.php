<?php
/**
 * log.php — Trazabilidad y acceso al historial de acciones.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Obtener el log completo de acciones, ordenado del más reciente al más antiguo.
 *
 * @param int $limit  Máximo de entradas a devolver. 0 = todas.
 * @return array
 */
function peaa_get_log( int $limit = 0 ): array {
    $log = get_option( 'peaa_action_log', [] );
    if ( ! is_array( $log ) ) {
        return [];
    }

    // Más recientes primero
    $log = array_reverse( $log );

    if ( $limit > 0 ) {
        $log = array_slice( $log, 0, $limit );
    }

    return $log;
}

/**
 * Obtener estadísticas del historial para el dashboard y la página de historial.
 *
 * `total` incluye todas las entradas válidas, incluidas las revertidas y
 * reemplazadas. `active` excluye ambas; `reversed` cuenta las revertidas.
 * Las entradas pending/partial siguen siendo activas a efectos históricos:
 * requieren revisión y no deben desaparecer de las estadísticas.
 *
 * @return array{total:int,active:int,reversed:int}
 */
function peaa_log_stats(): array {
    $log = get_option( 'peaa_action_log', [] );

    if ( ! is_array( $log ) ) {
        return [
            'total'    => 0,
            'active'   => 0,
            'reversed' => 0,
        ];
    }

    $total    = 0;
    $active   = 0;
    $reversed = 0;

    foreach ( $log as $entry ) {
        if ( ! is_array( $entry ) ) {
            continue;
        }

        $total++;

        if ( ! empty( $entry['reversed'] ) ) {
            $reversed++;
            continue;
        }

        if ( ! empty( $entry['superseded'] ) ) {
            continue;
        }

        $active++;
    }

    return [
        'total'    => $total,
        'active'   => $active,
        'reversed' => $reversed,
    ];
}

/**
 * Etiquetas legibles para cada acción en el log.
 *
 * @param string $action
 * @return string
 */
function peaa_action_label( string $action ): string {
    $labels = [
        'trust'   => 'Marcado como confiable',
        'degrade' => 'Degradado a suscriptor',
        'block'   => 'Bloqueado',
        'delete'  => 'Eliminado',
        'revert'  => 'Revertido',
    ];
    return $labels[ $action ] ?? $action;
}

/**
 * CSS class para cada acción (para colorear la UI).
 *
 * @param string $action
 * @return string
 */
function peaa_action_class( string $action ): string {
    $classes = [
        'trust'   => 'peaa-action--trust',
        'degrade' => 'peaa-action--degrade',
        'block'   => 'peaa-action--block',
        'delete'  => 'peaa-action--delete',
    ];
    return $classes[ $action ] ?? '';
}



/**
 * Obtener usuarios gestionados con acción activa para mostrarlos aunque ya no sean admins.
 *
 * @return array[]
 */
function peaa_get_managed_users(): array {
	$items = [];

	foreach ( peaa_get_managed_user_ids() as $uid ) {
		$state  = peaa_get_managed_state( $uid );
		$active = peaa_get_latest_active_log_entry( (int) $uid );
		$record = $active ? $active['entry'] : $state;

		if ( ! $record ) {
			continue;
		}

		$user   = get_userdata( $uid );
		$action = $record['action'] ?? '';

		$items[ $uid ] = [
			'user_id'      => $uid,
			'login'        => $user ? $user->user_login : 'Usuario no disponible',
			'email'        => $user ? $user->user_email : '—',
			'registered'   => $user ? $user->user_registered : '',
			'roles'        => $user ? (array) $user->roles : [],
			'exists'       => (bool) $user,
			'action'       => $action,
			'action_label' => peaa_action_label( $action ),
			'action_class' => peaa_action_class( $action ),
			'action_date'  => $record['date'] ?? '',
			'executor'     => $record['executor'] ?? '—',
			'revertible'   => (bool) $user && $action !== 'delete' && peaa_can_run_action( (int) $uid, 'revert' ),
		];
	}

	// Reconstruir también desde el historial si faltan metadatos persistentes.
	$log = get_option( 'peaa_action_log', [] );

	if ( is_array( $log ) ) {
		foreach ( array_reverse( $log ) as $entry ) {
			if (
				! is_array( $entry ) ||
				empty( $entry['user_id'] ) ||
				! empty( $entry['reversed'] ) ||
				! empty( $entry['superseded'] ) ||
				! in_array( ( $entry['action'] ?? '' ), [ 'trust', 'degrade', 'block' ], true )
			) {
				continue;
			}

			$uid = (int) $entry['user_id'];
			$latest = peaa_get_latest_active_log_entry( $uid );
			if ( $latest ) {
				$latest_entry = $latest['entry'];
				if ( in_array( ( $latest_entry['action'] ?? '' ), [ 'degrade', 'block' ], true ) && in_array( ( $latest_entry['status'] ?? '' ), [ 'pending', 'partial' ], true ) && ! peaa_log_entry_privileges_committed( $latest_entry ) ) {
					continue;
				}
			}

			if ( isset( $items[ $uid ] ) ) {
				continue;
			}

			$user   = get_userdata( $uid );
			$action = $entry['action'];

			$items[ $uid ] = [
				'user_id'      => $uid,
				'login'        => $entry['user_login'] ?? ( $user ? $user->user_login : 'Usuario no disponible' ),
				'email'        => $user ? $user->user_email : '—',
				'registered'   => $user ? $user->user_registered : '',
				'roles'        => $user ? (array) $user->roles : [],
				'exists'       => (bool) $user,
				'action'       => $action,
				'action_label' => peaa_action_label( $action ),
				'action_class' => peaa_action_class( $action ),
				'action_date'  => $entry['date'] ?? '',
				'executor'     => $entry['executor'] ?? '—',
				'revertible'   => (bool) $user && peaa_can_run_action( (int) $uid, 'revert' ),
			];
		}
	}

	if ( ! empty( $items ) ) {
		usort( $items, static function ( array $a, array $b ): int {
			return strcmp( (string) $b['action_date'], (string) $a['action_date'] );
		} );
	}

	return array_values( $items );
}
/**
 * Limpiar el historial conservando acciones activas y hasta 500 entradas totales cuando sea posible.
 * Se llama automáticamente después de cada escritura.
 */
function peaa_trim_log(): void {
	$lock = peaa_acquire_log_lock();

	if ( null === $lock ) {
		return;
	}

	try {
		$log = get_option( 'peaa_action_log', [] );

		if ( ! is_array( $log ) || count( $log ) <= 500 ) {
			return;
		}

		// Conservar todas las acciones activas y eliminar primero las revertidas
		// más antiguas, manteniendo el orden cronológico del historial restante.
		$to_remove = count( $log ) - 500;

		foreach ( $log as $index => $entry ) {
			if ( $to_remove <= 0 ) {
				break;
			}

			if ( is_array( $entry ) && ! empty( $entry['reversed'] ) ) {
				unset( $log[ $index ] );
				$to_remove--;
			}
		}

		update_option( 'peaa_action_log', array_values( $log ) );
	} finally {
		peaa_release_log_lock( $lock );
	}
}