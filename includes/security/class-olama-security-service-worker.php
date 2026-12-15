<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Service_Worker {
    const CLEANUP_HASH='0f67713f863c27f2a07dbe2e7085e59a78ae7a4333939fd6c9ce7ce8d52518ea';
    public static function inventory() {
        $items=array();$files=glob(ABSPATH.'*.js');$settings=Olama_Security_Installer::settings();if(!is_array($files)){return $items;}foreach($files as $path){if(is_link($path)){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'service_worker','event_type'=>'service_worker_symlink','object_type'=>'file','object_key'=>'/'.basename($path),'title'=>'Symlink skipped for root JavaScript'));continue;}if(!is_file($path)){continue;}$probe=Olama_Security_IOC::scan_file($path,(int)$settings['max_read_bytes']);$content=@file_get_contents($path,false,null,0,262144);$name_ioc=Olama_Security_IOC::match_string(basename($path));$candidate=$name_ioc||$probe['match']||'/nochain-sw.js'==='/'.basename($path)||false!==stripos((string)$content,'serviceWorker')||preg_match('/addEventListener\s*\(\s*[\'\"](?:install|activate|fetch)[\'\"]/i',(string)$content);if($candidate){$items['/'.basename($path)]=array('hash'=>hash_file('sha256',$path),'size'=>filesize($path),'ioc'=>$name_ioc?:($probe['match']?:''),'truncated'=>!empty($probe['truncated']));}}return $items;
    }
    public static function compare() {
        $current=self::inventory();$approved=Olama_Security_Baseline::active_items('service_worker');
        foreach($current as $path=>$data){$expected=isset($approved[$path])?$approved[$path]['hash_value']:'';$special='/nochain-sw.js'===$path&&self::CLEANUP_HASH===$data['hash'];$expiry=new DateTimeImmutable('2026-09-30 23:59:59',wp_timezone());$expired=$special&&current_datetime()>$expiry;
            if($data['ioc']){$sev='CRITICAL';$title='Known IOC in Service Worker';}elseif($expected&&$expected!==$data['hash']&&!$special){$sev='CRITICAL';$title='Approved Service Worker hash changed';}elseif($special&&$expired){$sev='WARNING';$title='Temporary Service Worker requires review';}elseif($special){continue;}elseif(!$expected){$sev='HIGH';$title='Unapproved Service Worker candidate';}else{continue;}
            Olama_Security_Events::record(array('severity'=>$sev,'category'=>'service_worker','event_type'=>'service_worker_integrity','object_type'=>'file','object_key'=>$path,'title'=>$title,'new_hash'=>$data['hash'],'old_hash'=>$expected?:null,'evidence'=>array('ioc'=>$data['ioc'],'size'=>$data['size'])));
        }return count($current);
    }
}
