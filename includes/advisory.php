<?php
defined('ABSPATH') || exit;

/** Manual, advisory-only. No model input can change state or trigger remediation. */
final class Olama_Advisory {
    private static function enabled() {
        return defined('OLAMA_REVIEW_KEY') && OLAMA_REVIEW_KEY && defined('OLAMA_REVIEW_MODEL') && OLAMA_REVIEW_MODEL;
    }

    public static function payload($r,$assessment) {
        // Explicit allowlist. Do not transmit request records, incident text or user input.
        $counts=[];
        foreach (['n','latency','worst','db','missing','errors','failed','save_count','save_ms','save_p95','unknown_writes','confirmed'] as $key) {
            $counts[$key]=is_numeric($r[$key] ?? null)?(float)$r[$key]:null;
        }
        foreach (['cpu','ram','disk','queue','steal','iowait'] as $key) {
            $counts[$key]=is_numeric($r['host'][$key] ?? null)?(float)$r['host'][$key]:null;
        }
        $signals=[];
        foreach ($assessment['items'] as $k=>$finding) $signals[$k]=$finding['severity'];
        return ['five_minute_metrics'=>$counts,'status'=>$assessment['status'],'weighted_coverage'=>$assessment['measured'],
            'signals'=>$signals,'last_24h'=>Olama_Report::summary(time()-DAY_IN_SECONDS,time())];
    }

    public static function panel($r,$assessment) {
        if (!current_user_can('manage_options')) return;
        echo '<section><details><summary>Optional AI review</summary>';
        if (self::enabled()) {
            echo '<p>Review the aggregate data below. Sending it to OpenAI may incur API charges. The response is advisory and cannot change settings.</p>';
            echo '<pre>'.esc_html(wp_json_encode(self::payload($r,$assessment),JSON_PRETTY_PRINT)).'</pre>';
            echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
            wp_nonce_field('olama_advisory');
            echo '<input type="hidden" name="action" value="olama_advisory"><label><input type="checkbox" name="consent" required value="1"> Send refreshed aggregates for one review</label> <button class="button">Request review</button></form>';
        } else echo '<p>Disabled. No data is sent. Configure a server-side API key and model as described in OPERATIONS.md to enable manual reviews.</p>';
        echo '</details></section>';
    }

    public static function request($payload) {
        if (!self::enabled()) return '';
        $response=wp_remote_post('https://api.openai.com/v1/responses',[
            'headers'=>['Authorization'=>'Bearer '.OLAMA_REVIEW_KEY,'Content-Type'=>'application/json'],
            'timeout'=>35,'redirection'=>0,'limit_response_size'=>131072,
            'body'=>wp_json_encode(['model'=>OLAMA_REVIEW_MODEL,'store'=>false,'max_output_tokens'=>1200,
                'instructions'=>'Review these sampled WordPress school exam metrics. In plain text under 180 words explain impact, up to three prioritized checks, and recovery evidence. Separate observations from speculation. Unknown means unavailable. Do not infer data loss, attacks, or successful saves without evidence.',
                'input'=>wp_json_encode($payload)]),
        ]);
        if (is_wp_error($response) || wp_remote_retrieve_response_code($response)!==200) return '';
        $result=json_decode(wp_remote_retrieve_body($response),true);
        if (($result['status'] ?? '')!=='completed') return '';
        foreach ($result['output'] ?? [] as $item) {
            foreach ($item['content'] ?? [] as $part) if (($part['type'] ?? '')==='output_text') return (string)$part['text'];
        }
        return '';
    }

    public static function run() {
        if (!current_user_can('olama_access_tools') || !current_user_can('manage_options') || empty($_POST['consent'])) wp_die('Forbidden','',['response'=>403]);
        check_admin_referer('olama_advisory');
        $now=time();
        $r=Olama_Operations::snapshot($now-299,$now+1);
        if (!$r || !self::enabled()) wp_die('Review unavailable.');
        $result=self::request(self::payload($r,Olama_Briefing::review($r)));
        nocache_headers();
        wp_die('<h1>AI review · Verify before acting</h1><p>'.nl2br(esc_html($result ?: 'No review returned. Check the configured model and API access.')).'</p><a href="'.esc_url(Olama_Alerts::link()).'">Return to Action Center</a>','Olama advisory',['response'=>200]);
    }
}
