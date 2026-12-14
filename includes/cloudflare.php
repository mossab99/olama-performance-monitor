<?php
defined('ABSPATH') || exit;

final class Olama_Cloudflare {
    public static function data() {
        $path=defined('OLAMA_EDGE_FILE')?OLAMA_EDGE_FILE:dirname(Olama_Operations::host_path()).'/edge.json';
        if (!@is_readable($path)) return [];
        $data=json_decode((string)@file_get_contents($path,false,null,0,1048576),true);
        return is_array($data) && is_array($data['rows'] ?? null)?$data:[];
    }

    public static function render($hours) {
        $data=self::data();
        echo '<h2>Cloudflare · zone analytics</h2>';
        if (!$data) {
            echo '<p>No private analytics snapshot. Configure the optional Cloudflare timer on the VPS. WordPress never needs the token.</p>';
            return;
        }
        $time=(int)$data['checked'];
        echo '<p>'.esc_html((time()-$time>1800?'Stale · ':'').wp_date('M j H:i:s',$time).' · '.$data['status']).'</p>';
        echo '<p>Sampled estimates across the entire zone. Origin counts require a nonzero origin response status. Security counts are sampled events, including blocks and challenges, and may differ from dashboard request totals. Each interval retains its top ten countries. * indicates an API limit.</p>';
        $countries=$events=$points=$rows=[];
        $total=$hits=$origin=$mitigated=0;
        foreach ($data['rows'] as $r) {
            if ($r['time']<time()-3600*$hours) continue;
            $points[$r['time']]=$r['requests'];
            $total+=$r['requests'];
            $hits+=$r['hits'];
            $origin+=$r['origin'];
            $mitigated+=$r['mitigations'];
            foreach ($r['countries'] as $k=>$n) $countries[$k]=($countries[$k] ?? 0)+$n;
            foreach ($r['actions'] as $k=>$n) $events[$k]=($events[$k] ?? 0)+$n;
            $rows[]=[wp_date('M j H:i',$r['time']).($r['capped']?' *':''),$r['requests'],$r['origin'],$r['hits'],$r['mitigations']];
        }
        if ($rows) {
            Olama_Insights::chart('Requests per recorded quarter hour',$points);
            array_unshift($rows,['Total',$total,$origin,$hits,$mitigated]);
        }
        foreach (['Top country codes'=>$countries,'Security events'=>$events] as $label=>$values) {
            arsort($values);
            $items=[];
            foreach (array_slice($values,0,12,true) as $key=>$n) $items[]=[$key,$n];
            Olama_Overview::table([$label,'Count'],$items);
        }
        Olama_Overview::table(['Interval end','Requests','Origin','Cache hits','Mitigation events'],$rows);
    }
}
