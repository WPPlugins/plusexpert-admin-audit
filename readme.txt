=== PlusExpert Admin Audit ===
Contributors: plusexpert
Tags: security, user-management, audit-log, user-roles, access-control
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.10.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Audit WordPress administrator accounts, elevated capabilities, and suspicious access.

== Description ==

Audit WordPress administrator accounts, elevated capabilities, and suspicious access.

PlusExpert Admin Audit inspects administrator roles, directly assigned capabilities, elevated custom roles and legacy user levels to help identify unexpected privileged access.

The plugin helps website owners detect suspicious administrator accounts, review sensitive access changes, and monitor important admin-related events.

Designed for lightweight monitoring without turning WordPress into a heavy security suite.

== Main Features ==

* Detect administrator roles and directly assigned sensitive capabilities
* Identify custom roles that grant administrative privileges
* Detect legacy user_level values of 10 or higher
* Review suspicious administrator patterns and hidden privilege assignments
* Revoke site roles, application passwords and active sessions during account blocking
* Keep reversible action snapshots in the audit history
* Lightweight and easy to use
* Simple and clean dashboard
* Designed using real-world hacked site scenarios

== Free Version ==

PlusExpert Admin Audit is a fully functional free plugin. It includes core admin visibility, auditing tools, suspicious admin detection, hidden admin detection, admin repair tools, and a complete action history log.

== Installation ==

1. Upload the plugin files to the `/wp-content/plugins/plusexpert-admin-audit/` directory, or install the plugin through the WordPress plugins screen.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Open the Admin Audit section from the WordPress admin menu.

== Frequently Asked Questions ==

= Does this plugin remove malware? =

No. This plugin focuses on administrator visibility, monitoring, and alerts.

= Does this plugin include a firewall? =

No. The goal is lightweight admin auditing and suspicious administrator detection.

= Does the free version work on its own? =

Yes. The plugin provides database-based privilege scanning, suspicious account detection, visibility checks and user remediation tools.

= Does the scan detect every backdoor or malware infection? =

No. The plugin audits stored privileges and searches selected active code locations for sensitive hook registrations. It is a diagnostic tool, not a complete malware scanner or a guarantee that a site is clean.

= Can blocking be reversed? =

The plugin stores a snapshot of the site's original role capabilities and user level before blocking or degrading an account. Reversal restores those privileges, but it does not restore an old password, application passwords or previous login sessions.

== Advanced Configuration ==

The visibility scan uses safe resource limits by default. Administrators can optionally define these constants in `wp-config.php`:

* `PEAA_VISIBILITY_MAX_SECONDS` — maximum scan duration in seconds (default: 10).
* `PEAA_VISIBILITY_MAX_FILES` — maximum PHP files per component (default: 500).
* `PEAA_VISIBILITY_MAX_FILE_SIZE` — maximum file size in bytes (default: 1048576).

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

= 1.10.4 =
* Restored the peaa_log_stats() helper used by the dashboard and action history pages.
* Corrected active-action statistics and clarified superseded history entries.

== Upgrade Notice ==

= 1.10.4 =
Improves action-history statistics and clarifies superseded records. Back up your site before applying account-remediation actions, and test security changes on a staging site first.
