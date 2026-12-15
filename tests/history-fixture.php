<?php
namespace Simple_History;
if (PHP_SAPI!=='cli' || getenv('OLAMA_DISPOSABLE_DB')!=='opmtest' || !defined('ABSPATH')) exit(1);
class Helpers {
    public static $allowed=true;
    public static function current_user_can_view_history(){return self::$allowed;}
}
class Log_Query {
    public function query($args) {
        if (!$args['ungrouped'] || !in_array('SimpleUserLogger:user_created',$args['messages'],true)) throw new \RuntimeException();
        return ['pages_count'=>2,'log_rows'=>[
            (object)['id'=>12,'date'=>'2026-11-17 23:35:28','logger'=>'SimpleUserLogger','context_message_key'=>'user_created',
                'context'=>['_user_id'=>'1','created_user_id'=>'11542','created_user_email'=>'PRIVATE@example.test','_user_login'=>'PRIVATE']],
            (object)['id'=>11,'date'=>'2026-11-17 23:35:22','logger'=>'SimplePluginLogger',
                'context'=>['_message_key'=>'plugin_installed','plugin_slug'=>'fixture-addon','plugin_upload_name'=>'PRIVATE.zip']],
            (object)['id'=>10,'date'=>'2026-11-17 23:34:00','logger'=>'SimpleUserLogger',
                'context'=>['_message_key'=>'user_login_failed','login_id'=>'1','login_email'=>'PRIVATE']],
        ]];
    }
}
