<?php
/**
 * Plugin Name: Olama Performance Monitor
 * Description: Controlled internal diagnostics for slow WordPress, admin, AJAX, REST, cron, and frontend requests.
 * Version: 1.0.0
 * Author: Olama
 * Text Domain: olama-performance-monitor
 */

if (!defined('ABSPATH')) {
    exit;
}

define('OLAMA_PERF_VERSION', '1.0.0');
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

register_activation_hook(__FILE__, array('Olama_Performance_Monitor_Activator', 'activate'));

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

function olama_performance_monitor_uninstall() {
    if (!defined('OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL') || !OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL) {
        return;
    }

    global $wpdb;
    $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_performance_logs`");
    $wpdb->query("DROP TABLE IF EXISTS `{$wpdb->prefix}olama_performance_module_rules`");
    delete_option(OLAMA_PERF_OPTION_SETTINGS);
    delete_option(OLAMA_PERF_OPTION_STATE);
}
register_uninstall_hook(__FILE__, 'olama_performance_monitor_uninstall');
