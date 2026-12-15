<?php
defined('ABSPATH') || exit;

final class Olama_Briefing {
    public static function download_form() {
        echo '<details class="ob-download"><summary>Download full diagnostic report</summary>';
        echo '<form action="'.esc_url(admin_url('admin-post.php')).'" method="get"><input type="hidden" name="action" value="olama_inspect">';
        wp_nonce_field('olama_inspect','_wpnonce',false);
        echo '<label>Report period <select name="period">';
        foreach (Olama_Report::PERIODS as $id=>$label) echo '<option value="'.$id.'" '.selected($id,'24h',false).'>'.$label.'</option>';
        echo '</select></label><label>Custom start <input type="date" name="from"></label><label>Custom end <input type="date" name="to"></label>';
        echo '<button class="button button-primary">Download JSON</button></form><p>Site time · Custom dates include both days, up to 31 days. Anonymized evidence includes up to 5,000 recent rows and a separate live assessment.</p></details>';
    }

    public static function review($r) {
        return Olama_Assessment::evaluate($r,Olama_Cloudflare::data(),Olama_Assessment::security(true),get_option('olama_ops_alerts',[]));
    }

    public static function headline($a,$exam=false) {
        $status=$a['status'];
        $tone=in_array($status,['Critical','Degraded'],true)?'urgent':(in_array($status,['Healthy','Stable where measured'],true)?'good':'check');
        echo '<section class="ob-head ob-'.$tone.'"><div><span class="ob-label">'.($exam?'Exam readiness':'System health').' · Last five minutes</span>';
        echo '<h2>'.esc_html($exam?$a['readiness']:$status).'</h2>';
        $message=$a['summary'];
        if ($exam) {
            $message=['Idle'=>'No recent exam writes. Run a test save and submission before the next sitting.',
                'Normal'=>'Recent exam operations are confirmed. Readiness under higher load is untested.',
                'Check infrastructure'=>'Resolve monitoring or infrastructure concerns before the next sitting.',
                'Unknown'=>'Insufficient exam evidence. Verify a test save and submission.'][$a['readiness']] ?? $a['areas']['Exams']['reason'];
        }
        echo '<p>'.esc_html($message).'</p><small>Checked '.esc_html(wp_date('H:i:s T')).'</small></div>';
        if (!$exam) {
            echo '<div class="ob-score"><strong>'.($a['score']===null?'Unrated':$a['score'].'<small> / 100</small>').'</strong>';
            echo '<span>'.esc_html($a['confidence']).' confidence · '.$a['measured'].'% coverage</span></div>';
        }
        echo '</section>';
    }

    public static function overview($a) {
        self::headline($a);
        $urls=['Exams'=>'exams','Website'=>'dashboard','Server'=>'health','Database'=>'database','Traffic'=>'traffic','Monitoring'=>'settings','Security'=>'security'];
        echo '<div class="ob-areas">';
        foreach ($a['areas'] as $area=>$v) {
            $tone=['Normal'=>'good','Watch'=>'check','High'=>'urgent','Critical'=>'urgent'][$v['state']] ?? 'neutral';
            echo '<a class="ob-'.$tone.'" href="'.esc_url(Olama_Alerts::link($urls[$area])).'">'.esc_html($area).'<strong>'.esc_html($v['state']).'</strong><small>'.esc_html($v['detail']).'</small></a>';
        }
        echo '</div><section><div class="ob-title"><h2>What needs attention</h2><a href="'.esc_url(Olama_Alerts::link()).'">Action Center ('.count($a['items']).')</a></div>';
        self::cards(array_slice($a['items'],0,3,true));
        if (count($a['items'])>3) echo '<p><a href="'.esc_url(Olama_Alerts::link()).'">See all '.count($a['items']).' checks and next steps →</a></p>';
        echo '</section>';
        self::period(time()-DAY_IN_SECONDS,time(),'Last 24 hours');
        echo '<details class="ob-explain"><summary>How we assessed the system</summary><p>Coverage is the weight of areas with usable evidence. An idle exam or missing SQL timing lowers confidence. A score needs 70% coverage, recent requests and a current recorder. Only the strongest signal in each area deducts points. Security findings can cap the score independently of traffic. Critical, high and watch signals cap the score at 49, 74 and 89.</p>';
        $rows=[];
        foreach ($a['areas'] as $area=>$v) $rows[]=[$area,$v['weight'],$v['state'],$v['deduction'],$v['reason']];
        Olama_Overview::table(['Area','Weight','Status','Points lost','Main signal'],$rows);
        echo '</details>';
    }

    public static function period($from,$to,$label) {
        $s=Olama_Report::summary($from,$to);
        echo '<section><div class="ob-title"><h2>'.esc_html($label).'</h2><span>'.$s['coverage_percent'].'% time covered</span></div><p>'.esc_html($s['interpretation']).'</p>';
        if ($s['critical'] || $s['warnings'] || $s['recovered']) {
            echo '<p><strong>Recorded alerts</strong> · '.$s['critical'].' critical · '.$s['warnings'].' other · '.$s['recovered'].' recovered</p>';
        }
        if ($s['coverage_minutes']>0) {
            $rows=[];
            foreach (['Current'=>$s,'Previous'=>$s['previous']] as $key=>$v) {
                $covered=$v['coverage_minutes']>0;
                $rows[]=[$key,$v['coverage_percent'].'%',$covered?$v['requests']:null,$v['mean_ms'],$covered?$v['saves']:null,$v['save_ms'],$covered?$v['unsuccessful']:null];
            }
            echo '<details><summary>Compare recorded measurements</summary>';
            Olama_Overview::table(['Period','Coverage','Rows','Mean ms','Autosaves','Mean save ms','Unsuccessful exam calls'],$rows);
            echo '</details>';
        }
        echo '</section>';
    }

    private static function cards($items,$manage=false) {
        if (!$items) echo '<p>No outstanding findings in the available measurements.</p>';
        $alerts=get_option('olama_ops_alerts',[]);
        foreach ($items as $key=>$i) {
            $alert=$alerts[$key] ?? null;
            $tone=['Info'=>'neutral','Watch'=>'check','High'=>'urgent','Critical'=>'urgent'][$i['severity']];
            echo '<article class="ob-item ob-'.$tone.'"><span class="ob-priority">'.esc_html($i['severity']).'</span><div><h3>'.esc_html($i['title']).'</h3>';
            if (isset($i['target'])) echo '<p>Start with <code>'.esc_html($i['target']).'</code></p>';
            echo '<p>'.esc_html($i['action']).'</p>';
            if (!empty($i['recheck'])) echo '<small>Awaiting fresh evidence to confirm recovery.</small> ';
            if (isset($i['state'])) echo '<small>'.esc_html($i['state']).'</small> ';
            if ($manage) {
                echo '<p>'.esc_html($i['evidence']).' <small>'.esc_html($i['confidence'] ?? '').'</small></p><p><strong>Verify</strong> · '.esc_html($i['verify']).'</p>';
                if ($alert && isset($i['state'])) {
                    echo '<p>First detected '.esc_html(wp_date('M j, H:i:s',$alert['first'])).' · Last seen '.esc_html(wp_date('M j, H:i:s',$alert['last'])).'</p>';
                    if (current_user_can('manage_options')) {
                        Olama_Overview::form('review_alert');
                        echo '<input type="hidden" name="finding" value="'.esc_attr($key).'"><input type="hidden" name="stamp" value="'.(int)$alert['first'].'">';
                        if ($i['state']==='Active') echo '<button class="button" name="state" value="Acknowledged">Acknowledge</button> ';
                        echo '<button class="button" name="state" value="Resolved">Mark resolved</button></form>';
                    }
                }
            }
            $url=Olama_Alerts::link($i['tab']);
            $label=['database'=>'View query timing','exams'=>'Review writes','site-health'=>'Open Site Health','settings'=>'Open settings',
                'health'=>'View server','traffic'=>'Review traffic','cloudflare'=>'View polls','incidents'=>'Open timeline','security'=>'Check scans',
                'dashboard'=>'Open report','compare'=>'Compare sessions'][$i['tab']] ?? 'View details';
            if (strpos($key,'security_')===0) {
                $url=Olama_Security_Guidance::url(substr($key,9));
                $label='Review findings';
            }
            if (in_array($key,['edge','host'],true) && current_user_can('manage_options')) {
                $path=$key==='host'?Olama_Operations::host_path():(defined('OLAMA_EDGE_FILE')?OLAMA_EDGE_FILE:dirname(Olama_Operations::host_path()).'/edge.json');
                echo '<p>Expected on this site · <code>'.esc_html($path).'</code></p>';
                if (wp_parse_url(home_url(),PHP_URL_HOST)==='lms.olama.online') {
                    echo '<small>'.($key==='host'?'The main site collector samples a different PHP pool. Configure a separate LMS sampler with its own status port.':'If both sites share a zone, ask the host to provide a read-only copy of the zone snapshot here. Keep the token private.').'</small>';
                }
            }
            echo '</div><a href="'.esc_url($url).'">'.esc_html($label).' →</a></article>';
        }
    }

    public static function page($tab) {
        echo '<div class="opm">';
        self::download_form();
        if ($tab==='actions') {
            $now=time();
            $r=Olama_Operations::snapshot($now-299,$now+1);
            if (!$r) { echo '<p>Monitoring data unavailable.</p></div>'; return; }
            $a=self::review($r);
            self::headline($a);
            echo '<section><h2>Action Center</h2><p>Live findings appear immediately. Recorded alerts can be acknowledged after the next check. Marking an alert resolved cannot hide a recurring signal.</p>';
            self::cards($a['items'],true);
            echo '</section>';
            Olama_Advisory::panel($r,$a);
            echo '<section><h2>Alert and notification history</h2><p>Mail acceptance does not confirm inbox delivery.</p>';
            $rows=[];
            foreach (get_option('olama_ops_notifications',[]) as $v) $rows[]=[wp_date('M j H:i:s',$v['time']),$v['type'],$v['title'],$v['delivery']];
            Olama_Overview::table(['Time','Event','Finding','Mail status'],$rows);
            echo '</section>';
        } else {
            self::period(time()-DAY_IN_SECONDS,time(),'Last 24 hours');
            self::period(time()-7*DAY_IN_SECONDS,time(),'Last seven days');
            echo '<section><h2>Daily reviews</h2><p>Saved at '.esc_html(get_option('olama_ops_hour','18:00')).' site time on the next scheduled check. Each review covers the preceding 24 hours.</p>';
            foreach (get_option('olama_ops_days',[]) as $day) echo '<details><summary>'.esc_html(wp_date('D, M j H:i',$day['time']).' · '.($day['status'] ?? '')).'</summary><p>'.nl2br(esc_html($day['body'])).'</p></details>';
            echo '</section>';
        }
        echo '</div>';
    }
}
