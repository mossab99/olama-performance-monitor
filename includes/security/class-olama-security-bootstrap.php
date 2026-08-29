<?php

if (!defined('ABSPATH')) {
    exit;
}

define('OLAMA_SECURITY_DB_VERSION', '1.1.0');
define('OLAMA_SECURITY_OPTION_SETTINGS', 'olama_security_settings');
define('OLAMA_SECURITY_OPTION_DB_VERSION', 'olama_security_db_version');
define('OLAMA_SECURITY_OPTION_INITIAL_REFERENCE', 'olama_security_initial_reference');
define('OLAMA_SECURITY_OPTION_HEARTBEAT', 'olama_security_last_heartbeat');

class Olama_Security_Bootstrap {
    private static $instance;
    private $ready = false;

    public static function instance() {
        if (!self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function init() {
        $this->load_classes();
        if (!Olama_Security_Installer::maybe_migrate()) {
            add_action('admin_notices', array($this, 'migration_notice'));
            return;
        }

        $this->ready = true;
        Olama_Security_Scheduler::init();
        (new Olama_Security_Observer())->init();
        (new Olama_Security_Notifier())->init();
        Olama_Security_Installer::repair_110_false_positive();
        Olama_Security_Installer::repair_111_expected_update();
        Olama_Security_Installer::repair_112_expected_hashes();
        Olama_Security_Installer::track_code_version();

        if (is_admin()) {
            (new Olama_Security_Admin())->init();
        }

        Olama_Security_Installer::ensure_initial_reference();
    }

    public function migration_notice() {
        if (current_user_can('manage_options')) {
            echo '<div class="notice notice-error"><p>' . esc_html__('Olama Security Monitor could not confirm its database migration. Security event writes are paused.', 'olama-performance-monitor') . '</p></div>';
        }
    }

    private function load_classes() {
        foreach (array('installer', 'events', 'ioc', 'user-monitor', 'plugin-monitor', 'service-worker', 'file-monitor', 'baseline', 'scanner', 'scheduler', 'health', 'notifier', 'observer', 'admin') as $class) {
            require_once OLAMA_PERF_DIR . 'includes/security/class-olama-security-' . $class . '.php';
        }
    }
}
