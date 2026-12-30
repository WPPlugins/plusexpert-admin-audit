<?php
/**
 * page-pro.php — P&aacute;gina informativa de PlusExpert Admin Audit Pro.
 *
 * @package PlusExpertAdminAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

function peaa_render_pro(): void {
    if ( ! peaa_current_user_can_audit() ) {
        wp_die( 'No tienes permisos para ver esta p&aacute;gina.' );
    }

    $groups = [
        'DIAGNÓSTICO DEL SITIO' => [
            [ 'label' => 'Escaneo manual del sitio', 'free' => true, 'pro' => true ],
            [ 'label' => 'Versión y estado de WordPress', 'free' => true, 'pro' => true ],
            [ 'label' => 'Versión de PHP y base de datos', 'free' => true, 'pro' => true ],
            [ 'label' => 'Configuración HTTPS', 'free' => true, 'pro' => true ],
            [ 'label' => 'Actualizaciones pendientes de plugins y temas', 'free' => true, 'pro' => true ],
            [ 'label' => 'Revisión de WP_DEBUG y WP-Cron', 'free' => true, 'pro' => true ],
            [ 'label' => 'Detección de instalación Multisite', 'free' => true, 'pro' => true ],
        ],
        'USUARIOS Y PRIVILEGIOS' => [
            [ 'label' => 'Detección de administradores y cuentas con privilegios elevados', 'free' => true, 'pro' => true ],
            [ 'label' => 'Identificación de capacidades inconsistentes', 'free' => true, 'pro' => true ],
            [ 'label' => 'Gestión de cuentas detectadas y registro de acciones', 'free' => true, 'pro' => true ],
            [ 'label' => 'Historial de acciones y reversiones disponibles', 'free' => true, 'pro' => true ],
        ],
        'FUNCIONES PRO' => [
            [ 'label' => 'Sitio Protegido', 'free' => false, 'pro' => true ],
            [ 'label' => 'Monitoring continuo', 'free' => false, 'pro' => true ],
            [ 'label' => 'Registro de Incidentes', 'free' => false, 'pro' => true ],
            [ 'label' => 'Alertas por correo', 'free' => false, 'pro' => true ],
            [ 'label' => 'Watchdog de cambios', 'free' => false, 'pro' => true ],
            [ 'label' => 'Hardening opcional', 'free' => false, 'pro' => true ],
            [ 'label' => 'Registro de auditoría avanzado', 'free' => false, 'pro' => true ],
            [ 'label' => 'Protección continua', 'free' => false, 'pro' => true ],
        ],
        'SOPORTE' => [
            [ 'label' => 'Soporte prioritario', 'free' => false, 'pro' => true ],
        ],
    ];
    ?>
    <div class="wrap peaa-wrap">

        <div class="peaa-header">
            <div class="peaa-header__brand">
                <div class="peaa-header__icon">
                    <span class="dashicons dashicons-star-filled"></span>
                </div>
                <div class="peaa-header__text">
                    <h1 class="peaa-header__title">Comparativa</h1>
                    <p class="peaa-header__desc">
                        Obt&eacute;n monitoreo avanzado y alertas inteligentes para proteger tus sitios WordPress.
                    </p>
                </div>
            </div>
        </div>

        <?php // ── NAVEGACIÓN POR PESTAÑAS ───────────────────────────────────── ?>
        <nav class="nav-tab-wrapper">
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . PEAA_SLUG ) ); ?>"
               class="nav-tab dashicons-before dashicons-search">Escanear</a>
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . PEAA_SLUG . '-log' ) ); ?>"
               class="nav-tab dashicons-before dashicons-list-view">Historial</a>
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . PEAA_SLUG . '-pro' ) ); ?>"
               class="nav-tab nav-tab-active dashicons-before dashicons-star-filled">Comparativa</a>
        </nav>

        <div class="peaa-section">
            <div class="peaa-section__header">
                <h2><span class="dashicons dashicons-chart-bar"></span> Comparativa Free vs PRO</h2>
                <p class="peaa-section__desc">
                    La versi&oacute;n FREE permite revisar el estado general del sitio y auditar cuentas con privilegios elevados. PRO agrega monitorizaci&oacute;n continua, protecci&oacute;n y herramientas avanzadas.
                </p>
            </div>

            <div class="peaa-table-wrap">
                <table class="peaa-table peaa-comp-table wp-list-table widefat fixed">
                    <thead>
                        <tr>
                            <th>Funci&oacute;n</th>
                            <th class="peaa-col-check peaa-comp-col-free">FREE</th>
                            <th class="peaa-col-check peaa-comp-col-pro">PRO</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php
                        $first = true;
                        foreach ( $groups as $category => $features ) :
                        ?>
                        <tr class="peaa-comp-category">
                            <td colspan="3"><?php echo esc_html( $category ); ?></td>
                        </tr>
                        <?php foreach ( $features as $f ) : ?>
                        <tr>
                            <td class="peaa-comp-feature">
                                <?php echo esc_html( $f['label'] ); ?>
                            </td>
                            <td class="peaa-col-check">
                                <?php if ( $f['free'] ) : ?>
                                    <span class="dashicons dashicons-yes-alt" style="color:#00a32a;"></span>
                                <?php else : ?>
                                    <span style="color:#ccc;">&mdash;</span>
                                <?php endif; ?>
                            </td>
                            <td class="peaa-col-check">
                                <?php if ( $f['pro'] ) : ?>
                                    <span class="dashicons dashicons-yes-alt peaa-comp-pro-check"></span>
                                <?php else : ?>
                                    <span style="color:#ccc;">&mdash;</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="peaa-upgrade-card">
            <div class="peaa-upgrade-card__content">
                <h2>Lleva la seguridad de WordPress al siguiente nivel</h2>
                <p>PlusExpert Admin Audit PRO ampl&iacute;a la auditor&iacute;a con monitorizaci&oacute;n continua, Sitio Protegido, alertas por correo, Watchdog de cambios y herramientas avanzadas de protecci&oacute;n.</p>
            </div>
            <div class="peaa-upgrade-card__action">
                <a href="<?php echo esc_url( PEAA_PRO_URL ); ?>"
                   class="button button-primary button-hero"
                   target="_blank"
                   rel="noopener noreferrer">
                    Actualizar a PRO
                </a>
            </div>
        </div>

        <div class="peaa-footer-info">
            <div class="peaa-footer-info__col">
                <strong>PlusExpert Admin Audit</strong>
                <span class="peaa-version-pill">v<?php echo esc_html( PEAA_VERSION ); ?></span>
            </div>
            <div class="peaa-footer-info__links">
                <a href="https://plusexpert.cl" target="_blank" rel="noopener noreferrer">
                    <span class="dashicons dashicons-admin-site-alt3"></span> plusexpert.cl
                </a>
                <a href="mailto:hola@plusexpert.cl">
                    <span class="dashicons dashicons-email-alt"></span> hola@plusexpert.cl
                </a>
            </div>
        </div>

    </div>
    <?php
}
