<?php
if (PHP_SAPI !== 'cli' || getenv('OLAMA_DISPOSABLE_DB') !== 'opmtest') exit(1);
chdir(dirname(__DIR__));
$content=sys_get_temp_dir().'/olama-test-'.bin2hex(random_bytes(5));
mkdir($content.'/plugins',0700,true);
mkdir($content.'/themes',0700,true);
define('ABSPATH',realpath('../../../').'/');
define('WP_CONTENT_DIR',$content);
define('OLAMA_REVIEW_KEY','mock-only-Key');
define('OLAMA_REVIEW_MODEL','mock-model');
define('OLAMA_METRICS_FILE',$content.'/host.json');
$fixture=['time'=>time(),'cpu'=>87,'steal'=>2,'iowait'=>1,'workers'=>3,'ram'=>44,'history'=>[]];
foreach ([15,10,5,0] as $age) $fixture['history'][]=['cpu'=>89,'time'=>time()-$age];
file_put_contents(OLAMA_METRICS_FILE,json_encode($fixture));
file_put_contents($content.'/edge.json',json_encode(['status'=>'OK','checked'=>time(),'rows'=>[
 ['time'=>time(),'requests'=>42,'origin'=>23,'hits'=>14,'actions'=>['block'=>5],'mitigations'=>5,'countries'=>['JO'=>12],'capped'=>false]
]]));
define('WP_CONTENT_URL','http://localhost/wp-content');
define('WP_SITEURL','http://localhost');
define('WP_HOME','http://localhost');
define('WP_INSTALLING',true);
define('DISABLE_WP_CRON',true);
define('WP_ADMIN',true);
define('WP_DEBUG',true);
define('DB_NAME','opmtest');
define('DB_USER','root');
define('DB_PASSWORD',getenv('OLAMA_TEST_PASSWORD') ?: '');
define('DB_HOST','127.0.0.1:43981');
define('DB_CHARSET','utf8mb4');
define('DB_COLLATE','');
$table_prefix='wp_';
$_SERVER['HTTP_HOST']='localhost';
$_SERVER['REQUEST_URI']='/wp-admin/admin.php?page=olama-performance-monitor';
$_SERVER['SERVER_PROTOCOL']='HTTP/1.1';
require ABSPATH.'wp-settings.php';
require_once ABSPATH.'wp-admin/includes/upgrade.php';
require_once ABSPATH.'wp-admin/includes/admin.php';
if (!is_blog_installed()) {
 make_db_current_silent();
 populate_options();
 populate_roles();
}
wp_installing(false);
$_GET['page']='olama-performance-monitor';
add_filter('user_has_cap',function($all){return ['olama_access_tools'=>true,'manage_options'=>true,'read'=>true]+$all;});
require 'olama-performance-monitor.php';
if (getenv('OPM_MAIL_WORKER')) {
    add_filter('pre_wp_mail','__return_true');
    $key='worker-'.getenv('OPM_MAIL_WORKER');
    Olama_Notifications::submit($key,'Critical','Opened',$key,'Concurrent test','Fixture');
    exit;
}
Olama_Operations::install();
$wpdb->query("INSERT INTO wp_olama_performance_logs (created_at,request_type,module,method) VALUES(NOW(),'ajax','MigrationCheck','GET')");
$wpdb->query('ALTER TABLE wp_olama_performance_logs ALGORITHM=COPY, DROP COLUMN category,DROP COLUMN country,DROP COLUMN profile,DROP COLUMN source_key');
update_option('olama_perf_schema_version',3);
Olama_Operations::install();
verify($wpdb->get_var("SELECT COUNT(*) FROM wp_olama_performance_logs WHERE module='MigrationCheck' AND profile IS NULL")>0,'v3 log preserved on upgrade');
function verify($x,$msg){if(!$x)throw new RuntimeException($msg); echo "PASS $msg\n";}
$wpdb->query("DELETE FROM wp_olama_performance_logs");
foreach (['incidents','cursor','history','protect','trends','limits','daily','alerts','seen','notifications','digest_date','hour','days','record','mail','regular','runtime','transitions','pause','policy'] as $key) delete_option('olama_ops_'.$key);
$wpdb->query('DELETE FROM wp_olama_monitor_mail');
verify(get_option('olama_perf_schema_version')==4,'schema');
$admin=new Olama_Performance_Monitor_Admin(new Olama_Performance_Monitor_Classifier());
foreach(['overview','dashboard','settings','actions','daily','health','cloudflare','database','compare','traffic','exams','incidents','rules','unknown'] as $tab){
 $_GET['tab']=$tab;
 ob_start(); $admin->render_page(); $html=ob_get_clean();
 verify(strlen($html)>800 && strpos($html,'Warning:')===false,$tab);
 
}
// Admin rendering can outlast the collector's one-minute history window.
$fixture['time']=time();
foreach ([15,10,5,0] as $i=>$age) $fixture['history'][$i]['time']=$fixture['time']-$age;
file_put_contents(OLAMA_METRICS_FILE,json_encode($fixture));
verify(Olama_Operations::host()['cpu_pressure']===1,'15 second CPU signal');
verify(Olama_Cloudflare::data()['rows'][0]['requests']===42,'private Cloudflare snapshot');
unlink(OLAMA_METRICS_FILE);
$signals=Olama_Diagnostics::rolling([['t'=>98,'n'=>6],['t'=>100,'n'=>5],['t'=>104,'n'=>1]],['n'=>5],['n'=>10],100);
verify($signals['n']['count']===11 && $signals['n']['first']===100,'rolling signal crosses cron boundary');
verify(!Olama_Diagnostics::rolling([['t'=>95,'n'=>9],['t'=>100,'n'=>1]],['n'=>5],['n'=>10],100),'expired observations excluded');
$profile=Olama_Diagnostics::profile([['SECRET',0.100],['SECRET',0.003]]);
verify(!str_contains($profile,'SECRET') && json_decode($profile,true)['duplicates']===1 && json_decode($profile,true)['slow']===1,'private query diagnostics');
verify(Olama_Diagnostics::category('//wp//xmlrpc.php','',200)==='XML-RPC','repeated slash XML-RPC');
require '../olama-exam-engine/includes/class-exam-engine.php';
class Olama_Exam_Manager {static function get_exam($id){return (object)['duration_minutes'=>10];} static function is_direct($e){return false;}}
class Olama_Exam_Grader {static function valid_answer(...$args){return true;} static function has_answer($a){return $a!==null;} static function grade($id){return ['graded'=>true];}}
function olama_exam_translate($s){return $s;}
$wpdb->query("CREATE TEMPORARY TABLE wp_olama_exam_attempts(id INT PRIMARY KEY,exam_id INT,submitted_at datetime NULL,submit_type varchar(30),exam_type varchar(20),started_at datetime, answers_json text, save_token varchar(32), grade_due datetime NULL)");
$wpdb->query("INSERT INTO wp_olama_exam_attempts VALUES(1,2,NULL,'','normal',NOW(),'{}','',NULL)");
$wpdb->query("ALTER TABLE wp_olama_exam_attempts ADD questions_snapshot_json TEXT, ADD question_count INT, ADD saved_count INT, ADD live_count INT, ADD last_saved_at DATETIME, ADD last_seen_at DATETIME, ADD save_issue INT, ADD is_preview INT DEFAULT 0, ADD monitor_revision INT DEFAULT 0, ADD deadline_override DATETIME");
$wpdb->update('wp_olama_exam_attempts',['questions_snapshot_json'=>json_encode([['question_id'=>0,'type'=>'single']])],['id'=>1]);
verify(Olama_Exam_Engine::autosave(1,'{}')===['saved'=>true],'unchanged autosave');
verify(Olama_Exam_Engine::autosave(1,'[1]')===['saved'=>true],'changed autosave');
verify(is_wp_error(Olama_Exam_Engine::submit(1,'broken')),'malformed final rejected');
verify(Olama_Exam_Engine::submit(1,'[2]')===['graded'=>true],'atomic submission');
verify(is_wp_error(Olama_Exam_Engine::autosave(1,'[3]')) && Olama_Exam_Engine::get_attempt(1)->answers_json==='[2]','late save rejected');
verify(is_wp_error(Olama_Exam_Engine::submit(1,'[3]')),'duplicate rejected');
$wpdb->query('ALTER TABLE wp_olama_exam_attempts DROP COLUMN answers_json');
$wpdb->query('UPDATE wp_olama_exam_attempts SET submitted_at=NULL');
$wpdb->suppress_errors(true);
verify(is_wp_error(Olama_Exam_Engine::autosave(1,'[4]')),'failed DB write');
$wpdb->suppress_errors(false);
Olama_Diagnostics::save(['profile'=>100,'sql'=>1,'sample'=>-4,'ram'=>125]);
verify(Olama_Diagnostics::limits()['sample']===1 && Olama_Diagnostics::limits()['ram']===100,'bounded preferences');
define('DOING_AJAX',true);
$_REQUEST['action']='olama_exam_autosave';
$_POST['previous_save_ms']=752;
$logger=new Olama_Performance_Monitor_Logger(new Olama_Performance_Monitor_Classifier());
$logger::start(5);
$logger->init();
$wpdb->query('SELECT 17');
$wpdb->query('SELECT 17');
do_action('olama_exam_write_result','autosave',22,1,'save_failed');
$logger->capture();
$diag=$wpdb->get_row("SELECT db_ms,profile FROM wp_olama_performance_logs ORDER BY id DESC LIMIT 1");
verify($diag->db_ms!==null && json_decode($diag->profile,true)['duplicates']>=1,'sampled WordPress query timing');
verify(wp_next_scheduled('olama_ops_urgent')>0,'failure queues expedited check');
$logger::stop();
$r=Olama_Operations::snapshot(time()-30,time()+1);
verify($r['save_count']==1 && $r['save_p95']==$r['save_p99'] && $r['save_p95']!==null,'save percentiles');
verify($r['failed'] && $r['exams'][0]['browser_ms']==752 && $r['attempts']==1,'write event');
update_option('olama_ops_cursor',time()-30);
sleep(1);
Olama_Operations::tick();
verify(!empty(get_option('olama_ops_trends')),'trend archive');
verify(!empty(get_option('olama_ops_incidents')[0]['last']['failed']),'incident opened');
foreach([1,2] as $n){
 $wpdb->query("INSERT INTO wp_olama_performance_logs (created_at,request_type,module,method,observed_at) VALUES(NOW(),'ajax','Test','GET',UNIX_TIMESTAMP())");
 sleep(1); Olama_Operations::tick();
}
verify(get_option('olama_ops_incidents')[0]['end']===null,'unrelated activity cannot close a write incident');
update_option('olama_ops_changes',[[time(),'Hardened WAF','','Manual marker']],false);
foreach (['notifications','actions','daily','overview','incidents','traffic','compare','database','health'] as $tab) {
 $_GET['tab']=$tab;
 ob_start(); $admin->render_page(); $html=ob_get_clean();
 verify(!str_contains($html,'Warning:') && !$wpdb->last_error,'populated '.$tab);
}
$now=time();
$live=Olama_Operations::snapshot($now-299,$now+1);
$a=Olama_Assessment::evaluate($live,[],null,get_option('olama_ops_alerts'));
$payload=Olama_Advisory::payload($live,$a);
verify(!str_contains(json_encode($payload),'attempt_key') && !str_contains(json_encode($payload),'mock-only-Key'),'advisory data allowlist');
$mock=function($pre,$args,$url) {
 verify($url==='https://api.openai.com/v1/responses' && json_decode($args['body'],true)['store']===false,'manual advisory request');
 return ['response'=>['code'=>200],'body'=>'{"status":"completed","output":[{"content":[{"type":"output_text","text":"Check saves"}]}]}'];
};
add_filter('pre_http_request',$mock,10,3);
verify(Olama_Advisory::request($payload)==='Check saves','mocked advisory response');
remove_filter('pre_http_request',$mock,10);
verify($a['status']==='Critical' && $a['items']['writes']['severity']==='Critical','confirmed failure overrides missing coverage');
verify(get_option('olama_ops_alerts')['writes']['state']==='Active','no exam recovery inferred from unrelated traffic');
$quiet=Olama_Operations::snapshot($now+1,$now+2);
$a=Olama_Assessment::evaluate($quiet,[]);
verify($a['score']===null && $a['status']!=='Healthy','missing observations cannot produce a green score');
$checked=current_datetime();
verify(!Olama_Report::range(['period'=>'custom','from'=>'2026-02-31','to'=>'2026-03-02'],$checked),'invalid dates rejected');
verify(Olama_Report::range(['period'=>'24h'],$checked)===[$checked->getTimestamp()-86400,$checked->getTimestamp()],'24h report interval');
$wpdb->query("UPDATE wp_olama_performance_logs SET uri='/sensitive-visitor',user_agent='NO-SHARE',source_key='secretkey'");
update_option('olama_ops_changes',[[$now-2,'Private marker','','Manual marker']],false);
$report=Olama_Report::build($now-86400,$now+1);
$json=wp_json_encode($report);
verify(!str_contains($json,'sensitive-visitor') && !str_contains($json,'NO-SHARE') && !str_contains($json,'secretkey') && !str_contains($json,'Private marker'),'report omits private fields');
verify(isset($report['executive_summary']['review'][0]) && !isset($report['exam_groups'][0]['exam_id']) && !empty($report['performance_bottlenecks']),'period advice and private exam grouping');
verify($report['current']['system_health']['status']==='Critical' && count($report['technical_evidence'])>=3 && !$wpdb->last_error,'complete report with independent evidence');
update_option('olama_ops_record',1);
$normal=$quiet;
$normal['n']=20;
$normal['db']=30;
$normal['mysql']=[['Variable_name'=>'Threads_running','Value'=>'1']];
$normal['host']=['cpu'=>12,'ram'=>42,'queue'=>0];
$normal['confirmed']=$normal['exam_calls']=4;
$healthy=Olama_Assessment::evaluate($normal,Olama_Cloudflare::data());
$stale=Olama_Assessment::evaluate($normal,['status'=>'OK','checked'=>time()-3600,'rows'=>[]]);
verify($stale['c']['edge']==='Stale' && $stale['status']==='Degraded','stale Cloudflare data flagged');
verify($healthy['score']===100 && $healthy['status']==='Healthy','full observed coverage');
$normal['failed']=$normal['write_errors']=1;
$bad=Olama_Assessment::evaluate($normal,Olama_Cloudflare::data());
verify($bad['score']<=49 && $bad['status']==='Critical','score capped for critical write failure');
require __DIR__.'/notifications.php';
update_option('olama_ops_protect',time()+60);
add_filter('olama_ops_deferrable_hooks',function(){return ['test_backup'];});
wp_schedule_single_event(time()-2,'test_backup');
wp_schedule_single_event(time()-2,'test_essential');
verify(!str_contains(json_encode(wp_get_ready_cron_jobs()),'test_backup') && str_contains(json_encode(wp_get_ready_cron_jobs()),'test_essential'),'selective deferral');
delete_option('olama_ops_protect');
verify(str_contains(json_encode(wp_get_ready_cron_jobs()),'test_backup'),'automatic resume');
foreach (['installer','events','health','baseline','admin','service-worker','user-monitor','file-monitor','ioc'] as $module) {
 require_once 'includes/security/class-olama-security-'.$module.'.php';
}
verify(Olama_Security_Installer::maybe_migrate(),'security schema');
$wpdb->query("DELETE FROM wp_olama_security_events");
$fixture=['severity'=>'CRITICAL','category'=>'uploads','event_type'=>'executable_upload','object_key'=>'logs/test-private.php','title'=>'Old finding','new_hash'=>hash('sha256','reviewed')];
$event=Olama_Security_Events::record($fixture);
Olama_Security_Events::record(['title'=>'Executable upload']+$fixture);
verify(Olama_Security_Events::get($event)['title']==='Executable upload','repeat observation refreshes title');
Olama_Security_Events::record(['category'=>'users','object_key'=>'11541','event_type'=>'privileged_user_added','title'=>'New privileged user']+$fixture);
Olama_Security_Events::record(['category'=>'files','object_key'=>'mu-plugins/runtime-loader.php','event_type'=>'critical_file_integrity','title'=>'Unknown loader']+$fixture);
Olama_Security_Events::record(['category'=>'service_worker','object_key'=>'/nochain-sw.js','event_type'=>'service_worker_integrity','title'=>'Changed service worker']+$fixture);
$security=Olama_Assessment::security();
verify(array_keys($security['plan'])===['upload','mu','access','worker'],'security plan orders review groups');
verify(!str_contains(wp_json_encode($security),'test-private.php'),'security summary excludes object keys');
$review=Olama_Assessment::evaluate($normal,Olama_Cloudflare::data(),$security);
verify($review['areas']['Security']['state']==='Critical' && $review['areas']['Traffic']['state']==='Normal','security separate from traffic');
$visible=Olama_Briefing::review($normal);
verify($visible['items']['security_upload']['target']==='logs/test-private.php','authorized dashboard shows first affected object');
verify(!str_contains(wp_json_encode(Olama_Report::build(time()-86400,time()+1)),'test-private.php'),'private target omitted from full report');
$securityAdmin=new Olama_Security_Admin();
foreach (['overview','findings'] as $tab) {
 $_GET['tab']=$tab;
 ob_start(); $securityAdmin->render(); $html=ob_get_clean();
 verify(str_contains($html,'review-upload') && str_contains($html,'inspect a copy as text'),'guided security '.$tab);
 verify(!$wpdb->last_error && !str_contains($html,'Warning:'),'clean security '.$tab);
}
$wpdb->query("INSERT INTO wp_olama_security_baselines (name,created_at,is_active,baseline_version) VALUES('Test',NOW(),1,'2.0.1')");
$testDir=$content.'/private-upload-test';
mkdir($testDir.'/logs',0700,true);
$redirectUploads=static function($paths) use ($testDir){$paths['basedir']=$testDir;return $paths;};
add_filter('upload_dir',$redirectUploads);
$approve=new ReflectionMethod($securityAdmin,'approve_upload');
file_put_contents($testDir.'/logs/test-private.php','changed');
verify(!$approve->invoke($securityAdmin,$event,$fixture['new_hash']),'reject upload changed since review');
file_put_contents($testDir.'/logs/test-private.php','reviewed');
verify(!$approve->invoke($securityAdmin,$event,hash('sha256','different')),'reject mismatched submitted hash');
verify($approve->invoke($securityAdmin,$event,$fixture['new_hash']),'allow reviewed matching hash');
remove_filter('upload_dir',$redirectUploads);
require __DIR__.'/security-replay.php';
$wpdb->query("CREATE TEMPORARY TABLE replay_olama_performance_logs LIKE wp_olama_performance_logs");
$wpdb->prefix="replay_";
if (!getenv("OLAMA_REPLAY_FILE")) exit(0);
$rows=json_decode(file_get_contents(getenv('OLAMA_REPLAY_FILE')),true);
$base=strtotime($rows[0]['created_at']);
$now=time();
foreach($rows as $log){ $log=array_intersect_key($log,array_flip(["id","created_at","request_type","module","method","elapsed_ms","action_name","peak_mb","query_count","http_status","uri"]));
 $log['category']=Olama_Diagnostics::category($log['uri'],$log['action_name'],$log['http_status']);
 $log['observed_at']=$now+strtotime($log['created_at'])-$base;
 $wpdb->insert('replay_olama_performance_logs',$log);
}
$now=$wpdb->get_var("SELECT MAX(observed_at) FROM replay_olama_performance_logs WHERE category='Probe'");
$r=Olama_Operations::snapshot($now-299,$now+1);
verify(isset($r['signals']['missing'],$r['signals']['probe'],$r['signals']['slow']),'scan and exam delay correlated');
$assessment=Olama_Assessment::evaluate($r,[]);
verify(str_contains($assessment['items']['delays']['evidence'],'Cause unconfirmed'),'exam correlation avoids causal claim');
verify(count(Olama_Diagnostics::context($now))>5,'per-second evidence');
verify($r['n']>=200 && $r['missing']>=200,'replay morning scan');
verify($r['attempts']==0 && !$r['failed'] && $r['top'][0]['cpu_ms']===null,'no fabricated CPU or confirmed saves');
update_option(OLAMA_PERF_OPTION_SETTINGS,['retention_limit'=>100]);
Olama_Performance_Monitor_Logger::enforce_retention();
verify($wpdb->get_var('SELECT COUNT(*) FROM replay_olama_performance_logs')==100,'exact retention');
update_option(OLAMA_PERF_OPTION_SETTINGS,[]);
