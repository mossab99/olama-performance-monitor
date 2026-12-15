<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Notifier {
    public function init(){add_action('olama_security_critical_event',array($this,'queue'),10,2);add_action('olama_security_notify',array($this,'send'));}
    public function queue($event,$context=array()){$pending=(array)get_option('olama_security_pending_notifications',array());$pending[(string)$event['id']]=array('event_id'=>(int)$event['id'],'force'=>!empty($context['reopened'])||!empty($context['escalated']));update_option('olama_security_pending_notifications',$pending,false);if(!wp_next_scheduled('olama_security_notify')){wp_schedule_single_event(time()+5,'olama_security_notify');}}
    public function send(){$pending=(array)get_option('olama_security_pending_notifications',array());delete_option('olama_security_pending_notifications');$settings=Olama_Security_Installer::settings();$recipients=array_filter(array_map('sanitize_email',preg_split('/[,\s]+/',(string)$settings['email_recipients'])));if(!$recipients){$recipients=array(sanitize_email(get_option('admin_email')));}foreach($pending as $job){$event=Olama_Security_Events::get($job['event_id']);if(!$event){continue;}$key='olama_security_mail_'.substr($event['fingerprint'],0,32);$last=(int)get_transient($key);if(!$job['force']&&$last&&time()-$last<(int)$settings['alert_cooldown']){continue;}$body="Severity: CRITICAL\nFinding: ".$event['title']."\nCategory: ".$event['category']."\nObject: ".$event['object_type'].' '.sanitize_text_field($event['object_key'])."\nFirst seen: ".$event['first_seen']."\nLast seen: ".$event['last_seen']."\nOccurrences: ".$event['occurrence_count']."\nDashboard: ".admin_url('admin.php?page=olama-security-monitor&tab=findings');if (class_exists('Olama_Security_Guidance')) {
            $steps=Olama_Security_Guidance::STEPS[Olama_Security_Guidance::group($event)];
            $body.="\nFirst step: ".$steps[1]."\nIf unexplained: ".$steps[2];
        }
        wp_mail($recipients,'[Olama Security] '.$event['title'],$body);set_transient($key,time(),max(3600,(int)$settings['alert_cooldown']));}}
}
