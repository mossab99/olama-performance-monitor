<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Scheduler {
    public static function init(){add_filter('cron_schedules',array(__CLASS__,'intervals'));add_action('olama_security_quick_scan',array(__CLASS__,'quick'));add_action('olama_security_heartbeat',array('Olama_Security_Health','check'));add_action('olama_security_continue_scan',array('Olama_Security_Scanner','run'));add_action('init',array(__CLASS__,'ensure'));}
    public static function intervals($schedules){$seconds=max(60,(int)Olama_Security_Installer::settings()['quick_interval']);$schedules['olama_security_quick']=array('interval'=>$seconds,'display'=>'Olama Security quick interval');$schedules['olama_security_heartbeat']=array('interval'=>300,'display'=>'Olama Security heartbeat');return $schedules;}
    public static function ensure(){if(!wp_next_scheduled('olama_security_heartbeat')){wp_schedule_event(time()+60,'olama_security_heartbeat','olama_security_heartbeat');}if(!wp_next_scheduled('olama_security_quick_scan')){wp_schedule_event(time()+90,'olama_security_quick','olama_security_quick_scan');}}
    public static function quick(){if(!Olama_Security_Installer::settings()['scans_paused']){Olama_Security_Scanner::run('quick');}}
    public static function reschedule(){wp_clear_scheduled_hook('olama_security_quick_scan');self::ensure();}
}
