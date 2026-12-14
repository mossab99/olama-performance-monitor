<?php
if (PHP_SAPI !== 'cli' || getenv('OLAMA_DISPOSABLE_DB') !== 'opmtest') exit(1);
chdir(dirname(__DIR__));
$content=sys_get_temp_dir().'/olama-test-'.bin2hex(random_bytes(5));
mkdir($content.'/plugins',0700,true);
mkdir($content.'/themes',0700,true);
define('ABSPATH',realpath('../../../').'/');
define('WP_CONTENT_DIR',$content);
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
Olama_Operations::install();
$wpdb->query("INSERT INTO wp_olama_performance_logs (created_at,request_type,module,method) VALUES(NOW(),'ajax','MigrationCheck','GET')");
$wpdb->query('ALTER TABLE wp_olama_performance_logs DROP COLUMN category,DROP COLUMN country,DROP COLUMN profile,DROP COLUMN source_key');
update_option('olama_perf_schema_version',3);
Olama_Operations::install();
verify($wpdb->get_var("SELECT COUNT(*) FROM wp_olama_performance_logs WHERE module='MigrationCheck' AND profile IS NULL")>0,'v3 log preserved on upgrade');
function verify($x,$msg){if(!$x)throw new RuntimeException($msg); echo "PASS $msg\n";}
$wpdb->query("DELETE FROM wp_olama_performance_logs");
foreach (['incidents','cursor','history','protect','trends','limits'] as $key) delete_option('olama_ops_'.$key);
verify(get_option('olama_perf_schema_version')==4,'schema');
$admin=new Olama_Performance_Monitor_Admin(new Olama_Performance_Monitor_Classifier());
foreach(['overview','dashboard','settings','health','cloudflare','database','compare','traffic','exams','incidents','rules','unknown'] as $tab){
 $_GET['tab']=$tab;
 ob_start(); $admin->render_page(); $html=ob_get_clean();
 verify(strlen($html)>800 && strpos($html,'Warning:')===false,$tab);
 
}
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
class Olama_Exam_Grader {static function grade($id){return ['graded'=>true];}}
function olama_exam_translate($s){return $s;}
$wpdb->query("CREATE TEMPORARY TABLE wp_olama_exam_attempts(id INT PRIMARY KEY,exam_id INT,submitted_at datetime NULL,submit_type varchar(30),exam_type varchar(20),started_at datetime, answers_json text, save_token varchar(32), grade_due datetime NULL)");
$wpdb->query("INSERT INTO wp_olama_exam_attempts VALUES(1,2,NULL,'','normal',NOW(),'{}','',NULL)");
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
verify(get_option('olama_ops_incidents')[0]['end']>0,'incident recovery');
update_option('olama_ops_changes',[[time(),'Hardened WAF','','Manual marker']],false);
foreach (['incidents','traffic','compare','database','health'] as $tab) {
 $_GET['tab']=$tab;
 ob_start(); $admin->render_page(); $html=ob_get_clean();
 verify(!str_contains($html,'Warning:') && !$wpdb->last_error,'populated '.$tab);
}
update_option('olama_ops_protect',time()+60);
add_filter('olama_ops_deferrable_hooks',function(){return ['test_backup'];});
wp_schedule_single_event(time()-2,'test_backup');
wp_schedule_single_event(time()-2,'test_essential');
verify(!str_contains(json_encode(wp_get_ready_cron_jobs()),'test_backup') && str_contains(json_encode(wp_get_ready_cron_jobs()),'test_essential'),'selective deferral');
delete_option('olama_ops_protect');
verify(str_contains(json_encode(wp_get_ready_cron_jobs()),'test_backup'),'automatic resume');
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
verify(count(Olama_Diagnostics::context($now))>5,'per-second evidence');
verify($r['n']>=200 && $r['missing']>=200,'replay morning scan');
verify($r['attempts']==0 && !$r['failed'] && $r['top'][0]['cpu_ms']===null,'no fabricated CPU or confirmed saves');
update_option(OLAMA_PERF_OPTION_SETTINGS,['retention_limit'=>100]);
Olama_Performance_Monitor_Logger::enforce_retention();
verify($wpdb->get_var('SELECT COUNT(*) FROM replay_olama_performance_logs')==100,'exact retention');
update_option(OLAMA_PERF_OPTION_SETTINGS,[]);
