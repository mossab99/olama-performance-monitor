<?php
if (PHP_SAPI!=='cli'||defined('ABSPATH')) exit(2);
define('ABSPATH',__DIR__);
function wp_date($format,$ts) { return gmdate($format,$ts); }
require dirname(__DIR__).'/includes/login-summary.php';
$now=time();
$rows=[];
foreach ([100,500,240] as $i=>$ms) {
    $rows[]=['observed_at'=>$now-($i===2?90000:20),'profile'=>json_encode(['login'=>[
        'kind'=>$i?'failure':'success','duration'=>$ms,'start_ms'=>1000+$i*20,'stages'=>['initialize'=>20,'authenticate'=>70],
        'exam'=>!$i,'network_class'=>$i?'school':'external',
    ]])];
}
[$groups,$stage,$peak]=Olama_Login_Summary::aggregate($rows,$now);
if ($groups['today']!==[2,100.0,500.0,1] || $stage!=='authenticate' || $peak!==2 || $groups['school'][0]!==1 ||
    $groups['exam'][0]!==1 || $groups['previous'][0]!==1 || Olama_Login_Summary::aggregate([],$now)!==[[],null,0]) throw new RuntimeException('Summary mismatch');
echo "PASS login summary\n";
