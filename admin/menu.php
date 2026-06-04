<?php
/**
 * menu.php — Registro del menú de administración.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

function peaa_register_menu(): void {
    add_menu_page(
        'PlusExpert Admin Audit',
        'PlusExpert Audit',
        'manage_options',
        PEAA_SLUG,
        'peaa_render_dashboard',
        'dashicons-shield-alt',
        75
    );

    add_submenu_page(
        PEAA_SLUG,
        'Auditoría de Administradores',
        'Auditoría',
        'manage_options',
        PEAA_SLUG,
        'peaa_render_dashboard'
    );

    add_submenu_page(
        PEAA_SLUG,
        'Historial de Acciones — PlusExpert Admin Audit',
        'Historial',
        'manage_options',
        PEAA_SLUG . '-log',
        'peaa_render_log'
    );

    add_submenu_page(
        PEAA_SLUG,
        'PlusExpert Admin Audit Pro',
        'PlusExpert Pro',
        'manage_options',
        PEAA_SLUG . '-pro',
        'peaa_render_pro'
    );
}
