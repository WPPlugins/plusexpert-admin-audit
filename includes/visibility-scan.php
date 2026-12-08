<?php
/**
 * visibility-scan.php — Detecta hooks PHP que podrían estar ocultando usuarios admins.
 *
 * Adaptado desde plusexpert-agent/includes/admin_visibility.php.
 * Busca add_action/add_filter sobre hooks críticos de usuarios en plugins y temas activos.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Escanear plugins activos y tema activo buscando hooks que oculten usuarios.
 *
 * @return array Lista de coincidencias encontradas con hook, archivo y snippet.
 */
function peaa_scan_visibility(): array {
    $results        = [];
    $GLOBALS['peaa_visibility_scan_limited'] = false;
    $start_time     = microtime( true );
    $max_time       = defined( 'PEAA_VISIBILITY_MAX_SECONDS' ) ? max( 1, (float) PEAA_VISIBILITY_MAX_SECONDS ) : 10.0;
    $max_file_size  = defined( 'PEAA_VISIBILITY_MAX_FILE_SIZE' ) ? max( 1, (int) PEAA_VISIBILITY_MAX_FILE_SIZE ) : 1024 * 1024;
    $max_files      = defined( 'PEAA_VISIBILITY_MAX_FILES' ) ? max( 1, (int) PEAA_VISIBILITY_MAX_FILES ) : 500;

    // Hooks que permiten ocultar usuarios o manipular capacidades
    $hooks = [
        'pre_user_query',      // Modifica la consulta de usuarios antes de ejecutarse
        'user_has_cap',        // Altera capacidades en runtime; hook común en plugins de seguridad
        'map_meta_cap',        // Redirige meta-capabilities; requiere contexto
        'editable_roles',      // Oculta roles del desplegable
        'views_users',         // Filtra las vistas del listado de usuarios
        'all_plugins',         // Puede ocultar plugins del listado
        'pre_get_users',
        'users_list_table_query_args',
        'rest_user_query',
        'get_user_metadata',
        'update_user_metadata',
        'delete_user_metadata',
        'determine_current_user',
        'authenticate',
        'rest_authentication_errors',
    ];

    $components = [];

    // 0. Drop-ins de WordPress que pueden cargarse antes o fuera del flujo normal.
    $dropins = [
        'db.php',
        'advanced-cache.php',
        'object-cache.php',
        'sunrise.php',
        'maintenance.php',
        'fatal-error-handler.php',
    ];
    foreach ( $dropins as $dropin ) {
        $dropin_path = WP_CONTENT_DIR . '/' . $dropin;
        if ( is_file( $dropin_path ) ) {
            $components[] = [
                'path'    => $dropin_path,
                'type'    => 'drop-in',
                'slug'    => $dropin,
                'is_file' => true,
            ];
        }
    }

    // 1. MU Plugins (cargan automáticamente, vector frecuente de backdoors)
    if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
        $components[] = [ 'path' => WPMU_PLUGIN_DIR, 'type' => 'mu-plugin', 'slug' => 'mu-plugins' ];
    }

    // 2. Escanear todo el tema hijo y el tema padre, no solo functions.php.
    $theme_dirs = [
        [ get_stylesheet_directory(), get_stylesheet() ],
        [ get_template_directory(), get_template() ],
    ];
    foreach ( $theme_dirs as $theme_dir ) {
        if ( is_dir( $theme_dir[0] ) ) {
            $components[] = [
                'path' => $theme_dir[0],
                'type' => 'theme',
                'slug' => $theme_dir[1],
            ];
        }
    }

    // 3. Plugins activos
    if ( defined( 'WP_PLUGIN_DIR' ) && is_dir( WP_PLUGIN_DIR ) ) {
        $active_plugins = (array) get_option( 'active_plugins', [] );
        if ( is_multisite() ) {
            $network_plugins = (array) get_site_option( 'active_sitewide_plugins', [] );
            $active_plugins = array_unique( array_merge( $active_plugins, array_keys( $network_plugins ) ) );
        }
        foreach ( $active_plugins as $plugin_path ) {
            $plugin_dir = dirname( WP_PLUGIN_DIR . '/' . $plugin_path );
            if ( $plugin_dir !== WP_PLUGIN_DIR ) {
                $components[] = [
                    'path' => $plugin_dir,
                    'type' => 'plugin',
                    'slug' => dirname( $plugin_path ),
                ];
            } else {
                $components[] = [
                    'path'    => WP_PLUGIN_DIR . '/' . $plugin_path,
                    'type'    => 'plugin',
                    'slug'    => $plugin_path,
                    'is_file' => true,
                ];
            }
        }
    }

    // Eliminar rutas duplicadas (por ejemplo, cuando no existe tema hijo).
    $unique_components = [];
    $seen_paths = [];
    foreach ( $components as $component ) {
        $component_path = wp_normalize_path( $component['path'] );
        if ( isset( $seen_paths[ $component_path ] ) ) {
            continue;
        }
        $seen_paths[ $component_path ] = true;
        $unique_components[] = $component;
    }
    $components = $unique_components;

    foreach ( $components as $component ) {
        if ( ( microtime( true ) - $start_time ) > $max_time ) {
            $GLOBALS['peaa_visibility_scan_limited'] = true;
            break;
        }

        $files = ! empty( $component['is_file'] )
            ? [ $component['path'] ]
            : peaa_get_php_files( $component['path'], $max_files );

        foreach ( $files as $file ) {
            if ( ( microtime( true ) - $start_time ) > $max_time ) {
                $GLOBALS['peaa_visibility_scan_limited'] = true;
                break 2;
            }

            if ( ! file_exists( $file ) ) {
                $GLOBALS['peaa_visibility_scan_limited'] = true;
                continue;
            }

            $file_size = @filesize( $file );
            if ( false === $file_size || $file_size > $max_file_size ) {
                $GLOBALS['peaa_visibility_scan_limited'] = true;
                continue;
            }

            $content = @file_get_contents( $file );
            if ( $content === false ) {
                $GLOBALS['peaa_visibility_scan_limited'] = true;
                continue;
            }

            $matches = peaa_find_hook_registrations( $content, $hooks );
            foreach ( $matches as $match ) {
                $hook    = $match['hook'];
                $offset  = $match['offset'];
                $start   = max( 0, $offset - 30 );
                $snippet = substr( $content, $start, 160 );

                $results[] = [
                    'hook'    => $hook,
                    'type'    => $component['type'],
                    'slug'    => $component['slug'] ?? $component['type'],
                    'file'    => str_replace( ABSPATH, '', $file ),
                    'snippet' => trim( $snippet ),
                ];
            }
        }
    }

    return $results;
}

/**
 * Encontrar registros literales de hooks sensibles usando tokens PHP.
 * Evita falsos positivos procedentes de comentarios y cadenas de documentación.
 *
 * @param string   $content
 * @param string[] $hooks
 * @return array<int,array{hook:string,offset:int}>
 */
function peaa_find_hook_registrations( string $content, array $hooks ): array {
	if ( ! function_exists( 'token_get_all' ) ) {
		// Reduced-precision fallback for PHP builds without ext-tokenizer.
		$GLOBALS['peaa_visibility_scan_limited'] = true;
		return peaa_find_hook_registrations_regex( $content, $hooks );
	}

	$tokens  = token_get_all( $content );
	$offsets = [];
	$offset  = 0;

	foreach ( $tokens as $index => $token ) {
		$offsets[ $index ] = $offset;
		$offset += is_array( $token ) ? strlen( $token[1] ) : strlen( $token );
	}

	$matches = [];
	$count   = count( $tokens );

	for ( $i = 0; $i < $count; $i++ ) {
		$token = $tokens[ $i ];

		if ( ! is_array( $token ) ) {
			continue;
		}

		$is_function_token = T_STRING === $token[0]
			|| ( defined( 'T_NAME_FULLY_QUALIFIED' ) && constant( 'T_NAME_FULLY_QUALIFIED' ) === $token[0] );

		if ( ! $is_function_token ) {
			continue;
		}

		$function_name = strtolower( ltrim( $token[1], '\\' ) );
		$previous = $i - 1;
		while ( $previous >= 0 && is_array( $tokens[ $previous ] ) && T_WHITESPACE === $tokens[ $previous ][0] ) {
			$previous--;
		}
		if ( $previous >= 0 ) {
			$previous_token = $tokens[ $previous ];
			$is_method_call = in_array( $previous_token, [ '->', '::' ], true )
				|| ( is_array( $previous_token ) && in_array( $previous_token[0], [ T_OBJECT_OPERATOR, T_DOUBLE_COLON ], true ) );
			if ( $is_method_call ) {
				continue;
			}
		}
		if ( ! in_array( $function_name, [ 'add_action', 'add_filter' ], true ) ) {
			continue;
		}

		$j = $i + 1;
		while ( $j < $count && is_array( $tokens[ $j ] ) && in_array( $tokens[ $j ][0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
			$j++;
		}

		if ( $j >= $count || '(' !== $tokens[ $j ] ) {
			continue;
		}

		$j++;
		while ( $j < $count && is_array( $tokens[ $j ] ) && in_array( $tokens[ $j ][0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
			$j++;
		}

		if ( $j >= $count || ! is_array( $tokens[ $j ] ) || T_CONSTANT_ENCAPSED_STRING !== $tokens[ $j ][0] ) {
			continue;
		}

		$literal = $tokens[ $j ][1];
		$hook    = stripcslashes( substr( $literal, 1, -1 ) );

		if ( in_array( $hook, $hooks, true ) ) {
			$matches[] = [
				'hook'   => $hook,
				'offset' => $offsets[ $i ],
			];
		}
	}

	// Inspect string payloads, heredoc bodies, constant concatenations and strict Base64
	// literals. These are heuristic indicators, not proof that the payload executes.
	$payloads = [];
	for ( $i = 0; $i < $count; $i++ ) {
		$token = $tokens[ $i ];
		if ( ! is_array( $token ) ) {
			continue;
		}
		if ( T_CONSTANT_ENCAPSED_STRING === $token[0] ) {
			$value = stripcslashes( substr( $token[1], 1, -1 ) );
			$payloads[] = [ 'value' => $value, 'offset' => $offsets[ $i ] ];

			// Join adjacent literal operands separated only by concatenation operators.
			$joined = $value;
			$j = $i;
			$literal_count = 1;
			while ( $j + 1 < $count ) {
				$k = $j + 1;
				while ( $k < $count && is_array( $tokens[ $k ] ) && in_array( $tokens[ $k ][0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) { $k++; }
				if ( $k >= $count || '.' !== $tokens[ $k ] ) { break; }
				$k++;
				while ( $k < $count && is_array( $tokens[ $k ] ) && in_array( $tokens[ $k ][0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) { $k++; }
				if ( $k >= $count || ! is_array( $tokens[ $k ] ) || T_CONSTANT_ENCAPSED_STRING !== $tokens[ $k ][0] ) { break; }
				$joined .= stripcslashes( substr( $tokens[ $k ][1], 1, -1 ) );
				$literal_count++;
				$j = $k;
			}
			if ( $literal_count > 1 ) {
				$payloads[] = [ 'value' => $joined, 'offset' => $offsets[ $i ] ];
				$i = $j;
			}
		} elseif ( T_ENCAPSED_AND_WHITESPACE === $token[0] ) {
			$payloads[] = [ 'value' => $token[1], 'offset' => $offsets[ $i ] ];
		}
	}

	foreach ( $payloads as $payload ) {
		$value = (string) $payload['value'];
		$candidates = [ $value ];
		$trimmed = trim( $value );
		if ( $trimmed !== '' && preg_match( '/^[A-Za-z0-9+\/=_\-\s]+$/', $trimmed ) ) {
			$decoded = base64_decode( preg_replace( '/\s+/', '', $trimmed ), true );
			if ( false !== $decoded && strlen( $decoded ) >= 12 ) {
				$candidates[] = $decoded;
			}
		}
		foreach ( $candidates as $candidate ) {
			foreach ( peaa_find_hook_registrations_regex( $candidate, $hooks ) as $payload_match ) {
				$matches[] = [ 'hook' => $payload_match['hook'], 'offset' => (int) $payload['offset'] ];
			}
		}
	}

	// Deduplicate repeated detections at the same source offset.
	$unique = [];
	foreach ( $matches as $match ) {
		$key = $match['hook'] . ':' . $match['offset'];
		$unique[ $key ] = $match;
	}
	return array_values( $unique );
}

/**
 * Regex fallback / payload scanner. Results are heuristic and should be reviewed.
 *
 * @param string   $content
 * @param string[] $hooks
 * @return array<int,array{hook:string,offset:int}>
 */
function peaa_find_hook_registrations_regex( string $content, array $hooks ): array {
	$matches = [];
	$pattern = '~\badd_(?:action|filter)\s*\(\s*([\'\"])(.*?)\1~is';
	if ( ! preg_match_all( $pattern, $content, $found, PREG_OFFSET_CAPTURE ) ) {
		return [];
	}
	foreach ( $found[2] as $index => $capture ) {
		$hook = stripcslashes( $capture[0] );
		if ( in_array( $hook, $hooks, true ) ) {
			$matches[] = [ 'hook' => $hook, 'offset' => (int) $found[0][ $index ][1] ];
		}
	}
	return $matches;
}

/**
 * Obtener archivos PHP de un directorio de forma recursiva con límite.
 *
 * @param string $dir
 * @param int    $limit
 * @return string[]
 */
function peaa_get_php_files( string $dir, int $limit ): array {
    if ( ! is_dir( $dir ) ) {
        return [];
    }

    $primary = [];
    $vendor  = [];
    $started = microtime( true );
    $max_time = defined( 'PEAA_VISIBILITY_MAX_SECONDS' ) ? max( 1, (float) PEAA_VISIBILITY_MAX_SECONDS ) : 10.0;
    try {
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS )
        );
        foreach ( $iterator as $file ) {
            if ( ( microtime( true ) - $started ) > $max_time ) {
                $GLOBALS['peaa_visibility_scan_limited'] = true;
                break;
            }
            if ( ! $file->isFile() || strtolower( $file->getExtension() ) !== 'php' ) {
                continue;
            }
            $path = $file->getPathname();
            if ( preg_match( '~(?:^|[\\/])vendor(?:[\\/]|$)~i', $path ) ) {
                if ( count( $vendor ) < $limit ) {
                    $vendor[] = $path;
                } else {
                    $GLOBALS['peaa_visibility_scan_limited'] = true;
                }
            } else {
                if ( count( $primary ) < $limit ) {
                    $primary[] = $path;
                } else {
                    // Once non-vendor files alone exceed the cap, vendor files cannot be selected.
                    $GLOBALS['peaa_visibility_scan_limited'] = true;
                    break;
                }
            }
        }
    } catch ( Throwable $e ) {
        $GLOBALS['peaa_visibility_scan_limited'] = true;
        $fallback = glob( $dir . '/*.php' ) ?: [];
        $primary = array_merge( $primary, array_slice( $fallback, 0, $limit ) );
    }

    sort( $primary, SORT_STRING );
    sort( $vendor, SORT_STRING );
    $all = array_merge( $primary, $vendor );
    if ( count( $all ) > $limit ) {
        $GLOBALS['peaa_visibility_scan_limited'] = true;
        $all = array_slice( $all, 0, $limit );
    }
    return $all;
}

/**
 * Obtener etiqueta legible para cada hook de visibilidad.
 *
 * @param string $hook
 * @return string
 */
function peaa_hook_label( string $hook ): string {
    $labels = [
        'pre_user_query' => 'Modifica consultas de usuarios en la base de datos',
        'user_has_cap'   => 'Hook de capacidades en tiempo real; frecuente en plugins legítimos, requiere revisión contextual',
        'map_meta_cap'   => 'Hook de meta-capacidades; frecuente en plugins legítimos, requiere revisión contextual',
        'editable_roles' => 'Modifica los roles visibles en el panel',
        'views_users'    => 'Filtra las vistas del listado de usuarios',
        'all_plugins'                 => 'Puede ocultar plugins del listado de plugins',
        'pre_get_users'               => 'Modifica los argumentos de consulta de usuarios',
        'users_list_table_query_args' => 'Modifica el listado de usuarios del escritorio',
        'rest_user_query'             => 'Modifica las consultas de usuarios de la API REST',
        'get_user_metadata'           => 'Puede alterar metadatos; usado también por plugins legítimos, requiere revisión contextual',
        'update_user_metadata'        => 'Puede interceptar cambios en metadatos; requiere revisión contextual',
        'delete_user_metadata'        => 'Puede interceptar la eliminación de metadatos; requiere revisión contextual',
        'determine_current_user'      => 'Hook sensible de autenticación; frecuente en plugins legítimos, requiere revisión contextual',
        'authenticate'                => 'Hook sensible de autenticación; frecuente en plugins legítimos, requiere revisión contextual',
        'rest_authentication_errors'  => 'Hook sensible de autenticación REST; frecuente en plugins legítimos, requiere revisión contextual',
    ];
    return $labels[ $hook ] ?? $hook;
}
