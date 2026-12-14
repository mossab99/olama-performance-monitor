# Olama Performance Monitor 1.6.0

## Rollout

1. Back up the site and use staging first. Install the monitor ZIP and open Olama Tools → Performance Monitor as an administrator before peak traffic. The first admin visit upgrades the log table and schedules a one-minute WordPress cron job. Confirm the overview opens and the database migration succeeds.
2. Install the matching Exam Engine 1.3.0 ZIP between exams. Deploy its PHP and JS together, purge cached assets and reopen student sessions. An older server ignores the new final snapshot. Never serve the new JavaScript against older PHP. Roll the pair back together if needed.
3. Run a short full capture with test accounts. Verify that an idle tab skips saves, then check a changed save, final submission, grading, essay answers, timeout, duplicate click and a disconnected client. Test concurrent students in staging before increasing usage.
4. Enable background recording and administrator email separately in Settings. Stop capture ends full logging only. Background mode records exam requests, login and XML-RPC paths, 404s, 5xx and about one in ten other requests, reduced to one in a hundred for two minutes after a detected incident. Full captures continue recording all requests except live polling. Compare sampled data cautiously.
5. Keep WP-Cron running at least once per minute with a reliable external scheduler where available. Cron can be delayed if workers stall. Row retention is a target with up to 5,000 old rows removed per run. Choose enough capacity for the desired window. At 100 requests per second, five minutes can require 30,000 rows.

## Exam rollout checks

- Open an administrator page between exams to finish the database update. Confirm the attempts table includes save_token, grade_due and the idx_grade_due index. Check GET_LOCK and RELEASE_LOCK on the WordPress database connection. Test opening the same account twice and changing an answer in both tabs. The outdated tab should report a conflict.
- Check that olama_exam_close_expired runs every minute. A submitted row with grade_due set is awaiting automatic grading. The first recovery is due after two minutes. Each run claims up to ten attempts. A pending essay result with grade_due cleared is awaiting manual review. Before rolling back, check for outstanding recovery work.
- During a capture compare retained saves per attempt, P95 and P99, queries per save, browser round trips and write failures for similar workloads. Idle students no longer send regular writes, so distinct writers undercount active students. The lock and deadlock differences cover the whole database server. The first window lacks a baseline. Short samples can make P99 equal the maximum.
- For staging query attribution, enable SAVEQUERIES for a short controlled test only. Compare startup, authorization and handler queries with representative plugins enabled. Stop profiling before load tests. The host sampler below provides CPU and RAM independently.
- Check for a pre-existing wp-content/grading_debug.log. Keep any required copy outside the web root with restricted access. Version 1.3.0 stops creating this file and leaves existing files untouched.
- Review legitimate XML-RPC clients and access logs with the host. If unused, deny the normalized XML-RPC path before PHP, including the observed repeated-slash URL. If required, limit excessive traffic at the edge while preserving known integrations. Verify normal family logins and exam writes after the change.

## Independent host sampler

The optional Python collector runs separately from PHP. Install Python 3 and psutil in a dedicated environment. Use a private directory outside the web root, writable by the collector and readable by the PHP service group. On Unix configure group inheritance for new files. Run the following under a supervised service account, substituting your paths.

```sh
python -m pip install psutil
python collector/olama_host.py /var/lib/olama/host.json
```

Add this to wp-config.php before WordPress loads.

```php
define('OLAMA_METRICS_FILE', '/var/lib/olama/host.json');
```

The file holds 360 samples at five-second intervals. It can be inspected independently during a WordPress outage. Values older than 90 seconds are unavailable on the dashboard. CPU, RAM and disk are as seen from the collector host. For PHP-FPM metrics, optionally specify --fpm-port and --fpm-path pointing to an existing local HTTP status endpoint returning FPM JSON. The denominator is current processes, not max_children. No public endpoint is required.

## Interpreting the data

The live view uses five minutes of retained rows. The technical report also includes older logs. Each cron check uses new observations since the previous check, capped at ten minutes. The recorder retains 60 windows and 20 incidents, including up to ten prior windows and the first and latest triggering windows. Two populated quiet windows indicate recovery. Detection email uses a 15-minute cooldown. WordPress mail transport must work. A host reading can be absent even when the PHP dashboard works.

An exam attempt is counted only after the integrated engine reports an operation. No student answers are sent to the monitor. Attempt keys are pseudonymous. A submission error can include a grading error after a successful database write. Check attempt status before retrying. Earlier validation failures, browser crashes, failed requests that never reach PHP and outstanding unsaved answers are outside this signal. Browser counters arrive on the next write and can be incomplete. Exam IDs alone may overlap across exam types.

Autosave comparison uses at least three previous quiet windows of roughly one minute with similar attempt counts. Olama version changes are first observed during admin visits. Timing correlation alone cannot identify a cause. MySQL counters describe the database server. SQL profiling is opt-in and respected when SAVEQUERIES is already configured. Explicit false prevents profiling. Avoid enabling expensive tracing during exams. Logger preparation time excludes the insert. The independent collector does not capture database failures or send alerts on its own.

Raw logs can include paths, user IDs, masked network addresses, and browser information during full captures. New logs drop URL query strings. Historical rows may contain student identifiers. Limit access and review exports before sharing. Clearing raw logs leaves incident summaries and history intact.

## Optional job deferral

The protection button appears only after a site developer approves specific nonessential WP-Cron hooks through the olama_ops_deferrable_hooks filter. Return an array of exact hook names. Never include exam saves, security jobs, or essential operations. Deferral leaves events queued for up to one hour. Resume manually in Settings or allow automatic expiry. Test on staging. External schedulers that bypass the WordPress ready-job API are unaffected.

## Test harness

Run php tests/integration.php from the local checkout with WordPress core and the sibling exam engine available. Use only a disposable MariaDB database named opmtest on loopback port 43981. Set OLAMA_DISPOSABLE_DB=opmtest and OLAMA_TEST_PASSWORD for the test account. The script creates WordPress tables and changes test options. Optionally set OLAMA_REPLAY_FILE to a December 13 export including the scan and slow autosaves. No student records or fixture are packaged. Grading is stubbed. This is a functional test, not a concurrency benchmark.
