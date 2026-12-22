<?php
/**
 * Plugin Name: Olama Performance Monitor
 * Description: Controlled performance diagnostics and always-observing security integrity monitoring for WordPress.
 * Version: 2.2.0-beta.2
 * Author: Olama
 * Text Domain: olama-performance-monitor
 */

if (!defined('ABSPATH')) {
    exit;
}

define('OLAMA_PERF_VERSION', '2.2.0-beta.2');
define('OLAMA_PERF_FILE', __FILE__);
define('OLAMA_PERF_DIR', plugin_dir_path(__FILE__));
define('OLAMA_PERF_URL', plugin_dir_url(__FILE__));
define('OLAMA_PERF_OPTION_SETTINGS', 'olama_perf_monitor_settings');
define('OLAMA_PERF_OPTION_STATE', 'olama_perf_monitor_state');
define('OLAMA_PERF_REQUEST_START', microtime(true));

require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-activator.php';
require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-classifier.php';
require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-logger.php';
require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-analyzer.php';
require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-exporter.php';
require_once OLAMA_PERF_DIR . 'includes/class-olama-performance-monitor-admin.php';
require_once OLAMA_PERF_DIR . 'includes/security/class-olama-security-bootstrap.php';

require_once OLAMA_PERF_DIR . 'includes/diagnostics.php';
require_once OLAMA_PERF_DIR . 'includes/insights.php';
require_once OLAMA_PERF_DIR . 'includes/cloudflare.php';
require_once OLAMA_PERF_DIR . 'includes/security/guidance.php';
require_once OLAMA_PERF_DIR . 'includes/security/history.php';
require_once OLAMA_PERF_DIR . 'includes/security/intelligence.php';
require_once OLAMA_PERF_DIR . 'includes/assessment.php';
require_once OLAMA_PERF_DIR . 'includes/recorder.php';
require_once OLAMA_PERF_DIR . 'includes/notifications.php';
require_once OLAMA_PERF_DIR . 'includes/notification-admin.php';
require_once OLAMA_PERF_DIR . 'includes/alerts.php';
require_once OLAMA_PERF_DIR . 'includes/report.php';
require_once OLAMA_PERF_DIR . 'includes/briefing.php';
require_once OLAMA_PERF_DIR . 'includes/advisory.php';
require_once OLAMA_PERF_DIR . 'includes/operations.php';
require_once OLAMA_PERF_DIR . 'includes/overview.php';
Olama_Operations::boot();

register_activation_hook(__FILE__, array('Olama_Performance_Monitor_Activator', 'activate'));

register_activation_hook(__FILE__, ['Olama_Operations','setup']);

function olama_security_monitor_activate() {
    require_once OLAMA_PERF_DIR . 'includes/security/class-olama-security-bootstrap.php';
    foreach (array('installer', 'scheduler', 'health', 'events', 'ioc', 'user-monitor', 'plugin-monitor', 'service-worker', 'file-monitor', 'baseline', 'scanner') as $class) {
        require_once OLAMA_PERF_DIR . 'includes/security/class-olama-security-' . $class . '.php';
    }
    if (Olama_Security_Installer::maybe_migrate()) {
        Olama_Security_Scheduler::init();
        Olama_Security_Scheduler::ensure();
    }
}
register_activation_hook(__FILE__, 'olama_security_monitor_activate');

function olama_performance_monitor_boot() {
    $classifier = new Olama_Performance_Monitor_Classifier();
    $logger     = new Olama_Performance_Monitor_Logger($classifier);
    $logger->init();

    if (is_admin()) {
        $admin = new Olama_Performance_Monitor_Admin($classifier);
        $admin->init();

        $exporter = new Olama_Performance_Monitor_Exporter();
        $exporter->init();
    }
}
add_action('plugins_loaded', 'olama_performance_monitor_boot', 1);

function olama_security_monitor_boot() {
    Olama_Security_Bootstrap::instance()->init();
}
add_action('plugins_loaded', 'olama_security_monitor_boot', 2);

function olama_performance_monitor_uninstall() {
    if (!defined('OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL') || !OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL) {
        return;
    }

    global $wpdb;
    $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_performance_logs`");
    $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_performance_module_rules`");
    Olama_Operations::disable();
    $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_monitor_mail`");
    foreach (Olama_Operations::OPTIONS as $key) {
        delete_option('olama_ops_' . $key);
    }
    delete_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION);
    delete_option(OLAMA_PERF_OPTION_SETTINGS);
    delete_option(OLAMA_PERF_OPTION_STATE);
    delete_option(Olama_Performance_Monitor_Activator::SCHEMA_OPTION);
    if (class_exists('Olama_Security_Installer')) {
        Olama_Security_Installer::uninstall();
    } else {
        require_once OLAMA_PERF_DIR . 'includes/security/class-olama-security-installer.php';
        Olama_Security_Installer::uninstall();
    }
}
register_uninstall_hook(__FILE__, 'olama_performance_monitor_uninstall');
