<?php
if (!defined('ABSPATH') || PHP_SAPI!=='cli' || getenv('OLAMA_DISPOSABLE_DB')!=='opmtest') exit(1);
$wpdb->query("DELETE FROM wp_olama_security_events");
delete_option('olama_security_recovery');
$intel=Olama_Security_Intelligence::class;
$start=time()-3600;
foreach ([
    [-420,'auth_failed','17'],[-60,'auth_success','17'],
    [0,'plugin_filesystem_added','private-addon'],[4,'privileged_user_added','11541'],
    [6,'plugin_activated','private-addon/main.php'],[8,'critical_file_integrity','mu-plugins/private-loader.php'],
    [13,'privileged_user_added','11542'],
] as [$offset,$kind,$key]) {
    $id=Olama_Security_Events::record(['event_type'=>$kind,'object_key'=>$key,'severity'=>'CRITICAL']);
    $wpdb->update('wp_olama_security_events',['first_seen'=>wp_date('Y-m-d H:i:s',$start+$offset)],['id'=>$id]);
}
$intel::correlate();
$intel::correlate();
$cases=$wpdb->get_results("SELECT * FROM wp_olama_security_events WHERE event_type='security_cluster'",ARRAY_A);
verify(count($cases)===1 && $cases[0]['severity']==='CRITICAL' && count(json_decode($cases[0]['evidence'],true)['events'])===7,'November incident replay groups seven signals once');
$public=$intel::report($start-500,time()+1);
$private=$intel::report($start-500,time()+1,true);
verify(!str_contains(json_encode($public),'private-addon') && !str_contains(json_encode($public),'11541') && str_contains(json_encode($private),'private-addon'),'security export scope');
verify(!$intel::clusters([$private['timeline'][0]+['first_seen'=>'2026-11-18 02:00:00','event_type'=>'plugin_filesystem_added'],['first_seen'=>'2026-11-18 02:11:00','event_type'=>'privileged_user_added']]),'unrelated changes outside window');
$intel::recheck();
mkdir(WP_PLUGIN_DIR.'/private-addon');
$intel::recheck();
$intel::recheck();
verify((int)$wpdb->get_var("SELECT COUNT(*) FROM wp_olama_security_events WHERE event_type='artifact_return'")===1,'single alert for returned plugin');
foreach (['overview','findings','access'] as $tab) {
    $_GET['tab']=$tab;
    ob_start(); $securityAdmin->render(); $html=ob_get_clean();
    verify(str_contains($html,$tab==='access'?'Privileged access':'Possible coordinated compromise') && !$wpdb->last_error,'security rendering '.$tab);
}
$login='fixture-admin';
$uid=username_exists($login) ?: wp_insert_user(['user_login'=>$login,'user_pass'=>wp_generate_password(40),'role'=>'administrator']);
verify(!is_wp_error($uid) && $uid,'disposable account');
$intel::init();
for ($i=0;$i<5;$i++) do_action('wp_login_failed',$login,new WP_Error('bad_login'));
do_action('wp_login',$login,get_userdata($uid));
$account=array_column($intel::access(),null,'id')[$uid];
verify($account['visible'] && $account['login_seen'] && $account['failures']==5 && $account['factor']==='Unknown','observed sign-in stats and unverified 2FA');
$hide=static function($query) use ($uid) {
    global $wpdb;
    $query->query_where.=" AND {$wpdb->users}.ID <> ".(int)$uid;
};
add_action('pre_user_query',$hide);
$intel::audit();
remove_action('pre_user_query',$hide);
verify((int)$wpdb->get_var("SELECT COUNT(*) FROM wp_olama_security_events WHERE event_type='visibility_gap'")===1,'database user missing from filtered WordPress query');
$path=$testDir.'/logs/test-private.php';
$valid="<?php exit; ?>\n".json_encode(['feature'=>'email','code'=>'error','ref'=>'ref','message'=>'test','timestamp'=>123,'level'=>'error']);
foreach ([$valid,$valid."\n<?php",str_replace('email','other',$valid)] as $i=>$body) {
    file_put_contents($path,$body);
    $meta=['size'=>strlen($body),'hash'=>hash('sha256',$body)];
    $hint=Olama_Security_File_Monitor::upload_hint('loginpress/logs/errors/email-'.str_repeat('a',32).'.php',$path,$meta);
    verify((bool)$hint===($i===0),'LoginPress structure '.$i);
}
verify(Olama_Security_IOC::match_string('olama-transportation-addon') && !Olama_Security_IOC::match_string('olama-transportation'),'distinguish known counterfeit from original');
verify(!$intel::clusters([['first_seen'=>'2026-11-18 02:34:00','event_type'=>'auth_success','object_key'=>'6'],['first_seen'=>'2026-11-18 02:35:00','event_type'=>'plugin_install','actor_user_id'=>7]]),'unrelated administrator install');
$deny=static function(){return 'capability_not_granted';};
add_filter('olama_security_capability',$deny);
verify($intel::report($start-500,time()+1,true)===null && $intel::report($start-500,time()+1)===null,'security report capability enforced');
remove_filter('olama_security_capability',$deny);
remove_action('shutdown',[$intel,'correlate']);

$at=strtotime('2026-11-17 23:35:00 UTC');
verify(Olama_Security_History::read($at-1800,$at+1800)['status']==='unavailable','optional history unavailable');
require __DIR__.'/history-fixture.php';
$tz=get_option('timezone_string');
update_option('timezone_string','Asia/Amman');
$sh=Olama_Security_History::read($at-1800,$at+1800,true);
verify($sh['more'] && $sh['events'][0]['time']==='2026-11-18 02:35:28','history time and pagination');
verify($sh['events'][0]['actor']===1 && $sh['events'][0]['target']===11542 && $sh['events'][1]['uploaded'] && $sh['events'][2]['target']===1,'history distinguishes actor and affected account');
$redacted=$intel::report($at-1800,$at+1800)['simple_history'];
verify(!str_contains(json_encode($sh),'PRIVATE') && array_keys($redacted['events'][0])===['time','type'],'history context redaction');
$_GET['history_at']='2026-11-18T02:35';
ob_start(); Olama_Security_History::render(); $html=ob_get_clean();
verify(str_contains($html,'User #11542') && str_contains($html,'Actor #1') && !str_contains($html,'PRIVATE'),'history review rendering');
unset($_GET['history_at']);
update_option('timezone_string',$tz);
Simple_History\Helpers::$allowed=false;
verify(!Olama_Security_History::read($at-1800,$at+1800,true)['events'],'history permissions respected');
