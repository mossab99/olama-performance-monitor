<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Health {
    public static function heartbeat($scan_id=0,$status='HEARTBEAT'){update_option(OLAMA_SECURITY_OPTION_HEARTBEAT,array('timestamp'=>time(),'plugin_version'=>OLAMA_PERF_VERSION,'schema_version'=>OLAMA_SECURITY_DB_VERSION,'last_scan_id'=>absint($scan_id),'last_scan_status'=>sanitize_key($status)),false);}
    public static function state(){ $settings=Olama_Security_Installer::settings();$beat=(array)get_option(OLAMA_SECURITY_OPTION_HEARTBEAT,array());$stale=empty($beat['timestamp'])||time()-(int)$beat['timestamp']>(int)$settings['heartbeat_stale'];return array('heartbeat'=>$beat,'stale'=>$stale,'cron_disabled'=>defined('DISABLE_WP_CRON')&&DISABLE_WP_CRON,'paused'=>!empty($settings['scans_paused'])); }
    public static function check(){self::heartbeat();$state=self::state();if($state['cron_disabled']){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'operations','event_type'=>'wp_cron_disabled','object_type'=>'scheduler','object_key'=>'wp-cron','title'=>'Scheduled security monitoring may not run reliably'));}}
}
