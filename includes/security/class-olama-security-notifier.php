<?php
defined('ABSPATH') || exit;

class Olama_Security_Notifier {
    public function init() {
        add_action('olama_security_critical_event',[$this,'queue'],10,2);
        add_action('olama_security_notify',[$this,'send']);
    }

    // Findings live in the security log. Only a single wake-up is needed for a batch.
    public function queue($event,$context=[]) {
        if (!wp_next_scheduled('olama_security_notify')) {
            wp_schedule_single_event(time()+5,'olama_security_notify');
        }
    }

    public function send() {
        delete_option('olama_security_pending_notifications');
        $settings=Olama_Security_Installer::settings();
        $rule=Olama_Notifications::rule('security',Olama_Notifications::settings());
        $level=$rule['severity']==='Automatic'?'Critical':$rule['severity'];
        Olama_Notifications::submit('security',$level,'Opened','security-'.time(),
            'Critical security findings','Review new or escalated critical findings in Security Monitor.',
            false,0,$settings['email_recipients'] ?? '');
    }
}
