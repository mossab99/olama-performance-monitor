<?php
if (!defined('ABSPATH')) { exit; }
class Olama_Security_Plugin_Monitor {
    public static function inventory() {
        if(!function_exists('get_plugins')){require_once ABSPATH.'wp-admin/includes/plugin.php';}
        $recognized=array();foreach(get_plugins() as $file=>$data){$recognized[$file]=array('name'=>$data['Name'],'version'=>$data['Version'],'active'=>is_plugin_active($file)?1:0);}
        $filesystem=array();if(is_dir(WP_PLUGIN_DIR)&&($h=@opendir(WP_PLUGIN_DIR))){while(false!==($name=readdir($h))){if('.'===$name||'..'===$name){continue;}if(is_link(WP_PLUGIN_DIR.'/'.$name)){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'plugins','event_type'=>'plugin_symlink','object_type'=>'file','object_key'=>$name,'title'=>'Symlink skipped in plugins directory'));continue;}if(is_dir(WP_PLUGIN_DIR.'/'.$name)||preg_match('/\.php$/i',$name)){$filesystem[$name]=is_dir(WP_PLUGIN_DIR.'/'.$name)?'directory':'php';}}closedir($h);}ksort($recognized);ksort($filesystem);return array('recognized'=>$recognized,'filesystem'=>$filesystem);
    }
    public static function compare() {
        $current=self::inventory();$items=Olama_Security_Baseline::active_items();$initial=(array)get_option(OLAMA_SECURITY_OPTION_INITIAL_REFERENCE,array());$ref=!empty($items)?Olama_Security_Baseline::plugin_reference($items):($initial['plugins']??array('recognized'=>array(),'filesystem'=>array()));
        foreach($current['filesystem'] as $key=>$type){
            $ioc=Olama_Security_IOC::match_string($key);
            if (!$ioc && isset($ref['filesystem'][$key])) continue;
            Olama_Security_Events::record(array('severity'=>$ioc?'CRITICAL':'HIGH','category'=>'plugins','event_type'=>'plugin_filesystem_added','object_type'=>'plugin','object_key'=>$key,'title'=>$ioc?'Known malicious plugin indicator detected':'Unapproved plugin filesystem entry','description'=>'A new top-level entry appeared in the plugins directory.','evidence'=>array('entry_type'=>$type,'ioc'=>$ioc?:'')));}
        foreach(array_diff_key((array)($ref['filesystem']??array()),$current['filesystem']) as $key=>$type){Olama_Security_Events::record(array('severity'=>'WARNING','category'=>'plugins','event_type'=>'plugin_filesystem_removed','object_type'=>'plugin','object_key'=>$key,'title'=>'Plugin filesystem entry removed'));}
        return count($current['filesystem']);
    }
}
