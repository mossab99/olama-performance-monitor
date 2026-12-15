<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_File_Monitor {
    public static function critical_inventory($scan_content=true) {
        $paths=array('wp-config.php'=>ABSPATH.'wp-config.php','.htaccess'=>ABSPATH.'.htaccess','.user.ini'=>ABSPATH.'.user.ini');
        foreach((array)glob(ABSPATH.'*.php') as $path){$paths[basename($path)]=$path;}
        foreach(array('advanced-cache.php','db.php','object-cache.php','sunrise.php','maintenance.php') as $file){$paths['wp-content/'.$file]=WP_CONTENT_DIR.'/'.$file;}
        if(defined('WPMU_PLUGIN_DIR')&&is_dir(WPMU_PLUGIN_DIR)){foreach((array)glob(WPMU_PLUGIN_DIR.'/*.php') as $path){$paths['mu-plugins/'.basename($path)]=$path;}}
        foreach(glob(OLAMA_PERF_DIR.'includes/security/*.php')?:array() as $path){$paths['plugins/'.basename(OLAMA_PERF_DIR).'/includes/security/'.basename($path)]=$path;}
        $out=array();$settings=Olama_Security_Installer::settings();foreach($paths as $relative=>$path){if(!file_exists($path)){continue;}if(is_link($path)){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'files','event_type'=>'unexpected_symlink','object_type'=>'file','object_key'=>$relative,'title'=>'Symlink skipped in monitored location'));continue;}if(!is_file($path)||!is_readable($path)){continue;}$hash=@hash_file('sha256',$path);$is_ioc_catalog='plugins/'.basename(OLAMA_PERF_DIR).'/includes/security/class-olama-security-ioc.php'===$relative;$ioc=$scan_content&&!$is_ioc_catalog?Olama_Security_IOC::scan_file($path,(int)$settings['max_read_bytes']):array('match'=>false,'truncated'=>false);$out[$relative]=array('hash'=>$hash,'size'=>(int)filesize($path),'mtime'=>(int)filemtime($path),'ioc'=>$ioc['match']?:'','truncated'=>!empty($ioc['truncated']));}ksort($out);return $out;
    }
    // Classification is a review hint only. No content is executed or included in evidence.
    public static function upload_hint($relative,$file,$metadata) {
        if (!empty($metadata['ioc']) || !empty($metadata['truncated']) || empty($metadata['hash'])
            || empty($metadata['size']) || $metadata['size']>65536 || is_link($file) || !is_file($file)) return '';
        $guard=basename($relative)==='index.php';
        if (!$guard && !preg_match('~^loginpress/logs/errors/email-[a-z0-9]{16,64}\.php$~D',$relative)) return '';
        $body=@file_get_contents($file,false,null,0,65537);
        if (!$body || strlen($body)!==$metadata['size'] || !hash_equals($metadata['hash'],hash('sha256',$body))) return '';
        if ($guard) return preg_match('~\A<\?php\s+// Silence is golden\.\s*\z~',$body)?'Standard directory guard':'';
        $lines=explode("\n",str_replace("\r\n","\n",rtrim($body,"\r\n")));
        if (array_shift($lines)!=='<?php exit; ?>' || !$lines) return '';
        foreach ($lines as $line) {
            if (strpos($line,'<?')!==false) return '';
            $row=json_decode($line,true,8);
            if (!is_array($row) || ($row['feature']??null)!=='email') return '';
            foreach (['timestamp','level','code','message','ref'] as $field) {
                if (!isset($row[$field]) || !is_scalar($row[$field])) return '';
            }
        }
        return 'LoginPress email log format';
    }

    public static function compare() {
        $current=self::critical_inventory(true);$all_items=Olama_Security_Baseline::active_items();$approved=array();foreach($all_items as $item_key=>$item){if(in_array($item['item_type'],array('critical_file','mu_plugin','dropin'),true)){$approved[$item_key]=$item;}}$initial=(array)get_option(OLAMA_SECURITY_OPTION_INITIAL_REFERENCE,array());$reference=!empty($approved)?$approved:($initial['files']??array());
        foreach($current as $key=>$data){$base=isset($approved[$key])?$approved[$key]:null;$initial_item=isset($reference[$key])?$reference[$key]:null;$old=$base?$base['hash_value']:(is_array($initial_item)?($initial_item['hash']??''):'');
            $authReview=strpos($key,'mu-plugins/')===0 && Olama_Security_IOC::auth_review(WPMU_PLUGIN_DIR.'/'.basename($key),Olama_Security_Installer::settings()['max_read_bytes']);
            if ($authReview) {
                $sev='CRITICAL';
                $title='MU plugin can set an authenticated session — verify authorization';
            } elseif($data['ioc']){$sev='CRITICAL';$title='Known IOC detected in monitored file';}elseif($old&&$old!==$data['hash']){$expected_hashes=(array)get_option('olama_security_expected_self_hashes',array());$expected_self=(0===strpos($key,'plugins/'.basename(OLAMA_PERF_DIR).'/')&&get_transient('olama_security_expected_self_update'))||(isset($expected_hashes[$key])&&hash_equals((string)$expected_hashes[$key],(string)$data['hash']));$sev=$expected_self?'WARNING':($base&&'wp-config.php'===$key?'CRITICAL':'HIGH');$title=$expected_self?'Expected security monitor update — review required':'Monitored critical file changed';}elseif(!$old){$sev=0===strpos($key,'mu-plugins/')?'CRITICAL':'HIGH';$title=0===strpos($key,'mu-plugins/')?'Unknown MU plugin discovered':'Unreviewed critical file discovered';}else{continue;}
            if ($key==='mu-plugins/olama-security-cleanup.php' && !$data['ioc'] && $data['hash']==='90e9449efb30088ce0a4b672bd8c035af70dfd487e1a664da79face7cb874dd8') {
                $title='Known cleanup plugin differs from reference — review retirement';
                $sev='WARNING';
            }
            Olama_Security_Events::record(array('severity'=>$sev,'category'=>'files','event_type'=>'critical_file_integrity','object_type'=>'file','object_key'=>$key,'title'=>$title,'old_hash'=>$old?:null,'new_hash'=>$data['hash'],'evidence'=>array('size'=>$data['size'],'ioc'=>$data['ioc'],'content_scan'=>$data['truncated']?'TRUNCATED':'COMPLETE')));
        }
        foreach($approved as $key=>$base){if(!isset($current[$key])){$critical=false!==strpos($key,'class-olama-security-bootstrap')||false!==strpos($key,'class-olama-security-events')||false!==strpos($key,'class-olama-security-scanner');Olama_Security_Events::record(array('severity'=>$critical?'CRITICAL':'HIGH','category'=>'files','event_type'=>'critical_file_missing','object_type'=>'file','object_key'=>$key,'title'=>'Monitored file is missing','old_hash'=>$base['hash_value']));}}
        return count($current);
    }
    public static function uploads_batch($cursor,$deadline,$limit) {
        $upload=wp_get_upload_dir();$root=$upload['basedir'];if(!$root||!is_dir($root)||is_link($root)){return array('done'=>true,'cursor'=>array(),'checked'=>0);}
        $queue=isset($cursor['queue'])&&is_array($cursor['queue'])?$cursor['queue']:array('');$current=isset($cursor['current'])?(string)$cursor['current']:null;$offset=isset($cursor['offset'])?absint($cursor['offset']):0;$checked=0;$found=array();
        $settings=Olama_Security_Installer::settings();while(($queue||null!==$current)&&$checked<$limit&&microtime(true)<$deadline){if(null===$current){$current=array_shift($queue);$offset=0;}$dir=rtrim($root.'/'.$current,'/');if(is_link($dir)||!is_dir($dir)){$current=null;continue;}$entries=@scandir($dir);if(false===$entries){$current=null;continue;}$total=count($entries);for($index=$offset;$index<$total;$index++){$name=$entries[$index];$offset=$index+1;if('.'===$name||'..'===$name){continue;}$child=ltrim($current.'/'.$name,'/');$path=$root.'/'.$child;if(is_link($path)){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'uploads','event_type'=>'uploads_symlink','object_type'=>'file','object_key'=>$child,'title'=>'Symlink skipped in uploads'));}elseif(is_dir($path)){$queue[]=$child;}elseif(preg_match('/\.(php|phtml|php5|php7|phar|inc)$/i',$name)){$ioc=Olama_Security_IOC::scan_file($path,(int)$settings['max_read_bytes']);$found[$child]=array('hash'=>@hash_file('sha256',$path),'size'=>(int)@filesize($path),'mtime'=>(int)@filemtime($path),'ioc'=>$ioc['match']?:'','truncated'=>!empty($ioc['truncated']));}$checked++;if($checked>=$limit||microtime(true)>=$deadline){break;}}if($offset>=$total){$current=null;$offset=0;}}
        $complete=empty($queue)&&null===$current;$approved=Olama_Security_Baseline::active_items('approved_upload');$reference=(array)get_option('olama_security_initial_upload_reference',array());$reference_complete=(bool)get_option('olama_security_initial_upload_reference_complete',false);foreach($found as $rel=>$data){$base=$approved[$rel]??null;if($base&&$base['hash_value']===$data['hash']&&!$data['ioc']){continue;}$known=isset($reference[$rel]);$severity=$data['ioc']?'CRITICAL':($base||($reference_complete&&!$known)?'CRITICAL':'HIGH');$title=$data['ioc']?'Known IOC in executable upload':($base?'Approved executable upload changed':($known?'Unapproved executable file in uploads':'New or unreviewed executable file in uploads'));$hint=self::upload_hint($rel,$root.'/'.$rel,$data);
            if ($hint && !$base) {
                $title=$hint.' — verify source before approval';
                $severity='WARNING';
            }
            Olama_Security_Events::record(array('severity'=>$severity,'category'=>'uploads','event_type'=>'executable_upload','object_type'=>'file','object_key'=>$rel,'title'=>$title,'old_hash'=>$base?$base['hash_value']:($known?$reference[$rel]['hash']:null),'new_hash'=>$data['hash'],'evidence'=>array('size'=>$data['size'],'mtime'=>$data['mtime'],'ioc'=>$data['ioc'],'content_scan'=>$data['truncated']?'TRUNCATED':'COMPLETE')));if(!$reference_complete&&!$known){$reference[$rel]=$data;}}
        if(!$reference_complete){update_option('olama_security_initial_upload_reference',$reference,false);if($complete){update_option('olama_security_initial_upload_reference_complete',1,false);}}
        return array('done'=>$complete,'cursor'=>array('queue'=>$queue,'current'=>$current,'offset'=>$offset),'checked'=>$checked,'found'=>$found);
    }
}
