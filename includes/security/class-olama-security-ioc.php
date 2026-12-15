<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_IOC {
    public static function catalog() {
        $built_in=array('olama-transportation-addon','wp_cache_uid','site-helper-1317e86c55e6','nc-dropin.php','runtime-sample.js','wpPerfSamplefe','nochain_admin_ips','nochain_plant','nochain_installer_slug','0x58460d0b3d4d6b03761c89120393c0c676676496','ultraspeed.pro','timelevel12.com','gpuh.gravityzone.army','gw.proxyvector.cc');
        $custom=preg_split('/\R+/',(string)Olama_Security_Installer::settings()['custom_iocs']);
        return array_values(array_unique(array_filter(array_map('trim',array_merge($built_in,$custom)),function($v){return strlen($v)>=3;})));
    }
    public static function match_string($value) { foreach(self::catalog() as $ioc){if(false!==stripos((string)$value,$ioc)){return $ioc;}} return false; }
    public static function auth_review($path,$limit) {
        if (is_link($path) || !is_file($path) || !is_readable($path)) return false;
        $body=@file_get_contents($path,false,null,0,min(262144,max(1,(int)$limit)));
        if (!$body) return false;
        return hash('sha256',$body)==='d19516b17e42bf76b3bc519340d1a44547191f97745e06c599f6c12284ac2922'
            || (stripos($body,'wp_set_auth_cookie')!==false && stripos($body,'wp_set_current_user')!==false
                && preg_match('/\$_(GET|POST|REQUEST|COOKIE)\b/',$body));
    }
    public static function scan_file($path,$max_bytes) {
        if(is_link($path)||!is_readable($path)||!is_file($path)){return array('match'=>false,'truncated'=>false,'error'=>'unreadable');}
        $handle=@fopen($path,'rb'); if(!$handle){return array('match'=>false,'truncated'=>false,'error'=>'open_failed');}
        $read=0;$tail='';$match=false;$chunk_size=65536;
        while(!feof($handle)&&$read<$max_bytes){$chunk=fread($handle,min($chunk_size,$max_bytes-$read));if(false===$chunk){break;}$read+=strlen($chunk);$hay=$tail.$chunk;$match=self::match_string($hay);if($match){break;}$tail=substr($hay,-256);}
        $truncated=!feof($handle);fclose($handle);return array('match'=>$match,'truncated'=>$truncated,'bytes_read'=>$read);
    }
}
