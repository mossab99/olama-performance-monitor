# Olama Performance Monitor 1.3.0

## Rollout

1. Back up the site and use staging first. Install the monitor ZIP and open Olama Tools → Performance Monitor as an administrator before peak traffic. The first admin visit upgrades the log table and schedules a one-minute WordPress cron job. Confirm the overview opens and the database migration succeeds.
2. Install the matching Exam Engine 1.2.2 ZIP between exams. Deploy its PHP and JS together, purge cached assets and reopen student sessions. An older server ignores the new final snapshot. Never serve the new JavaScript against older PHP. Roll the pair back together if needed.
3. Run a short full capture with test accounts. Verify an unchanged save, changed save, final submission, grading, essay answers, timeout, duplicate click and a disconnected client. Test concurrent students in staging before increasing usage.
4. Enable background recording and administrator email separately in Settings. Stop capture ends full logging only. Background mode records exam write results, 5xx and about one in ten other requests, reduced to one in a hundred for two minutes after a detected incident. Full captures continue recording all requests except live polling. Compare sampled data cautiously.
5. Keep WP-Cron running at least once per minute with a reliable external scheduler where available. Cron can be delayed if workers stall. Row retention is a target with up to 5,000 old rows removed per run. Choose enough capacity for the desired window. At 100 requests per second, five minutes can require 30,000 rows.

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

The file holds 360 samples at ten-second intervals. It can be inspected independently during a WordPress outage. Values older than 90 seconds are unavailable on the dashboard. CPU, RAM and disk are as seen from the collector host. For PHP-FPM metrics, optionally specify --fpm-port and --fpm-path pointing to an existing local HTTP status endpoint returning FPM JSON. The denominator is current processes, not max_children. No public endpoint is required.

## Interpreting the data

The live view uses five minutes of retained rows. The technical report also includes older logs. Each cron check uses new observations since the previous check, capped at ten minutes. The recorder retains 60 windows and 20 incidents, including up to ten prior windows and the first and latest triggering windows. Two populated quiet windows indicate recovery. Detection email uses a 15-minute cooldown. WordPress mail transport must work. A host reading can be absent even when the PHP dashboard works.

An exam attempt is counted only after the integrated engine reports an operation. No student answers are sent to the monitor. Attempt keys are pseudonymous. A submission error can include a grading error after a successful database write. Check attempt status before retrying. Earlier validation failures, browser crashes, failed requests that never reach PHP and outstanding unsaved answers are outside this signal. Browser counters arrive on the next write and can be incomplete. Exam IDs alone may overlap across exam types.

Autosave comparison uses at least three previous quiet windows of roughly one minute with similar attempt counts. Olama version changes are first observed during admin visits. Timing correlation alone cannot identify a cause. MySQL counters describe the database server. SQL duration is read only if SAVEQUERIES is already active. Avoid enabling expensive tracing during exams. Logger preparation time excludes the insert. The independent collector does not capture database failures or send alerts on its own.

Raw logs can include paths, user IDs, masked network addresses, and browser information during full captures. New logs drop URL query strings. Historical rows may contain student identifiers. Limit access and review exports before sharing. Clearing raw logs leaves incident summaries and history intact.

## Optional job deferral

The protection button appears only after a site developer approves specific nonessential WP-Cron hooks through the olama_ops_deferrable_hooks filter. Return an array of exact hook names. Never include exam saves, security jobs, or essential operations. Deferral leaves events queued for up to one hour. Resume manually in Settings or allow automatic expiry. Test on staging. External schedulers that bypass the WordPress ready-job API are unaffected.

## Test harness

Run php tests/integration.php from the local checkout with WordPress core and the sibling exam engine available. Use only a disposable MariaDB database named opmtest on loopback port 43981. Set OLAMA_DISPOSABLE_DB=opmtest and OLAMA_TEST_PASSWORD for the test account. The script creates WordPress tables and changes test options. Optionally set OLAMA_REPLAY_FILE to the original 358-row JSON fixture. No student records or fixture are packaged. Grading is stubbed. This is a functional test, not a concurrency benchmark.
