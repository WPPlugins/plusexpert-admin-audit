=== PlusExpert Admin Audit ===
Contributors: plusexpert
Tags: security, user-management, audit-log, user-roles, access-control
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.10.18
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Audit WordPress administrator accounts, review privileged access, and understand your website's security status.

== Description ==

PlusExpert Admin Audit is a lightweight WordPress security auditing and visibility plugin designed to help website owners identify unexpected administrator privileges, review sensitive access changes, and understand important security and configuration aspects of their WordPress installation.

The plugin combines administrator auditing with a general Site Status assessment, helping administrators identify potential weaknesses and understand why certain configurations deserve attention.

Its diagnostics provide practical information and educational resources to help website owners understand what has been detected, why it matters, and what they can review next.

Designed for lightweight monitoring and guidance without turning WordPress into a heavy security suite.

== Main Features ==

* Detect administrator roles and directly assigned sensitive capabilities.
* Identify custom roles that grant administrative privileges.
* Detect legacy user_level values of 10 or higher.
* Review suspicious administrator patterns and hidden privilege assignments.
* Review important administrator-related activity and access changes.
* Revoke site roles, application passwords and active sessions during account blocking.
* Keep reversible action snapshots in the audit history.
* Review the installed WordPress version and available updates.
* Check PHP and database information.
* Verify HTTPS configuration.
* Review debugging mode and scheduled tasks (WP-Cron).
* Identify the WordPress installation type (single site or Multisite).
* Check pending plugin and theme updates.
* Access educational resources explaining Site Status diagnostics and their importance.
* Lightweight and easy to use.
* Simple and clean dashboard.
* Designed using real-world hacked site scenarios.

== Free Version ==

PlusExpert Admin Audit provides useful administrator visibility, auditing tools, suspicious administrator detection, hidden administrator detection, account remediation tools, and a complete action history log.

It also includes Site Status diagnostics to help administrators review important WordPress, PHP, database, HTTPS, debugging, scheduled task, installation type, and plugin/theme update information.

Site Status checks are informational and do not automatically modify WordPress settings. Administrators remain in control of any configuration changes.

== Installation ==

1. Upload the plugin files to the `/wp-content/plugins/plusexpert-admin-audit/` directory, or install the plugin through the WordPress plugins screen.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Open the Admin Audit section from the WordPress admin menu.

== Frequently Asked Questions ==

= Does this plugin remove malware? =

No. This plugin focuses on administrator visibility, monitoring, auditing, and Site Status diagnostics. It is not a malware removal tool.

= Does this plugin include a firewall? =

No. The goal is lightweight administrator auditing, suspicious administrator detection, and practical WordPress security visibility.

= Does the free version work on its own? =

Yes. The plugin provides database-based privilege scanning, suspicious account detection, user remediation tools, Site Status diagnostics, and action history.

= Does the scan detect every backdoor or malware infection? =

No. The administrator audit checks stored privileges and administrator accounts. Site Status reviews selected WordPress configuration and update information. Neither is a complete malware scanner or a guarantee that a site is clean.

= Can blocking be reversed? =

The plugin stores a snapshot of the site's original role capabilities and user level before blocking or degrading an account. Reversal restores those privileges, but it does not restore an old password, application passwords or previous login sessions.

= Does Site Status automatically change my WordPress settings? =

No. Site Status checks are informational. They help administrators understand their website's configuration and identify aspects that may deserve attention. They do not automatically modify site settings.

== Support ==

Documentation and support:

https://plusexpert.cl/admin-audit/

== Screenshots ==

1. Main dashboard
2. Suspicious administrator detection
3. Admin audit overview
4. Admin monitoring interface
5. Action history log

== Privacy ==

The plugin performs its core administrator auditing and remediation locally within the WordPress installation. Its core scanning and remediation features do not require an external account or remote security service.

== Data and Uninstallation ==

By default, uninstalling the plugin preserves its audit history and related user metadata. To delete the plugin's stored data when uninstalling, define the following constant as true in wp-config.php before uninstalling:

`define( 'PEAA_DELETE_DATA_ON_UNINSTALL', true );`

== Changelog ==

= 1.10.18 =
* Added “Aprender más” educational links to the read-only Site Status checks for WordPress core, database, HTTPS, debugging mode, scheduled tasks (WP-Cron), installation type, and plugin/theme updates.
* Preserved the existing “Ver plugins” and “Ver temas” administration links alongside the new educational links.
* Educational links open in a new tab with `rel="noopener noreferrer"`. The existing PHP article link remains unchanged.
* No changes to scanner detection, update execution, account detection, or remediation actions.

= 1.10.9 =
* Removed the redundant “Volver a escanear” button and completion timestamp from the results area; the primary “Escanear ahora” control remains at the beginning of the scan workflow.
* No changes to scan detection, results, or account actions.

= 1.10.8 =
* Kept the detected privileged-account table inside its corresponding collapsible section and opened that section by default so the relationship between heading and results is immediately clear. The section remains collapsible; detection and account actions are unchanged.

= 1.10.6 =
* Organized scan results into independently collapsible sections with visible result counts.

= 1.10.5 =
* Added the initial read-only Site Status scanner module, reporting WordPress, PHP, database, HTTPS, plugin/theme updates, debugging and WP-Cron information. Scan results are informational and do not modify site settings.

= 1.10.4 =
* Restored the peaa_log_stats() helper used by the dashboard and action history pages.
* Corrected active-action statistics and clarified superseded history entries.

== Upgrade Notice ==

= 1.10.18 =
Adds educational “Learn more” links to the read-only Site Status diagnostics, helping administrators understand important WordPress configuration and update checks.

= 1.10.9 =
Removes the redundant rescan control from the results area. Use the primary scan button at the beginning of the workflow.

= 1.10.8 =
Keeps the detected privileged-account list within its collapsible section and opens that section by default. The section can still be collapsed.