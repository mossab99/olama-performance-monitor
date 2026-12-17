<?php
defined('ABSPATH') || exit;
final class Olama_Login_Summary {
    public static function aggregate($rows,$now) {
        $groups=$stages=$edges=[];
        foreach($rows as $row) {
            $d=json_decode($row['profile']??'',true)['login']??null;
            if (!is_array($d) || !is_numeric($d['duration']??null) ||
                !in_array($d['kind']??'',['success','failure','mfa_failure','mfa_challenge','credential_ok'],true)) continue;
            $time=(int)$row['observed_at'];
            if ($time<$now-172800 || $time>$now) continue;
            $keys=['previous'];
            if ($time>=$now-86400) {
                $keys=['today',empty($d['exam'])?'regular':'exam',wp_date('Y-m-d H:00',$time)];
                if (in_array($d['network_class']??'',['school','external'],true)) $keys[]=$d['network_class'];
                foreach ((array)($d['stages']??[]) as $key=>$value)
                    if (is_numeric($value)) $stages[$key][]=(float)$value;
                if (isset($d['start_ms'])) {
                    $edges[]=[(float)$d['start_ms'],1];
                    $edges[]=[(float)$d['start_ms']+(float)$d['duration'],-1];
                }
            }
            foreach ($keys as $key) {
                $groups[$key]['ms'][]=(float)$d['duration'];
                $groups[$key]['failed']=($groups[$key]['failed']??0)+(int)in_array($d['kind'],['failure','mfa_failure'],true);
            }
        }
        $out=[];
        foreach ($groups as $key=>$group) {
            $values=$group['ms'];
            sort($values);
            $n=count($values);
            $out[$key]=[$n,round($values[(int)ceil($n*.5)-1]),round($values[(int)ceil($n*.95)-1]),$group['failed']];
        }
        $means=array_map(fn($v)=>array_sum($v)/count($v),$stages);
        arsort($means);
        sort($edges);
        $active=$peak=0;
        foreach($edges as [$time,$delta]) $peak=max($peak,$active+=$delta);
        return [$out,array_key_first($means),$peak];
    }
    public static function render() {
        global $wpdb;
        $now=time();
        $rows=$wpdb->get_results($wpdb->prepare("SELECT observed_at,profile FROM {$wpdb->prefix}olama_performance_logs
            WHERE observed_at >= %d AND profile IS NOT NULL AND profile LIKE %s ORDER BY id DESC LIMIT 2000",
            $now-172800,'%"login":%'),ARRAY_A);
        [$stats,$slow,$peak]=self::aggregate($rows?:[],$now);
        $t=static fn($ar,$en)=>translate(is_rtl()?$ar:$en,'olama-performance-monitor');
        echo '<section><h2>'.esc_html($t('أداء تسجيل الدخول','Sign-in performance')).'</h2>';
        if (!$stats) {
            echo '<p>'.esc_html($t('لا توجد عينات دخول خلال ٤٨ ساعة. تحقق من تفعيل القياس والمراقبة.','No timed sign-ins captured in 48 hours. Check capture and login timing settings.')).'</p></section>';
            return;
        }
        echo '<p>'.esc_html($t('عينات مسجلة فقط · آخر ٢٠٠٠ سجل · الأوقات بالمللي ثانية','Captured samples only · newest 2,000 profiles · times in ms')).'</p>';
        $labels=['today'=>$t('آخر ٢٤ ساعة','Last 24 hours'),'previous'=>$t('الفترة السابقة','Previous 24 hours'),
            'regular'=>$t('عادي','Regular'),'exam'=>$t('اختبارات','Exam'),'school'=>$t('المدرسة','School'),'external'=>$t('خارجي','External')];
        $table=[];
        foreach ($labels+array_combine(array_keys($stats),array_keys($stats)) as $key=>$label)
            if (isset($stats[$key])) $table[]=array_merge([$label],$stats[$key]);
        Olama_Overview::table([$t('الفترة أو المجموعة','Window or group'),$t('العينات','Samples'),$t('المعتاد','Median'),$t('البطيء','P95'),$t('فشل','Failures')],$table);
        if ($slow) echo '<p>'.esc_html($t('أبطأ مرحلة بالمتوسط','Slowest stage by mean').' · '.$slow).'</p>';
        if ($peak) echo '<p>'.esc_html($t('أعلى عدد متزامن مرصود','Peak observed concurrent sign-ins').' · '.$peak).'</p>';
        echo '</section>';
    }
}
