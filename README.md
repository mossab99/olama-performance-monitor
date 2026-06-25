# Olama Performance Monitor

Internal WordPress diagnostic plugin for short, administrator-controlled performance windows.

## Behavior

- Off by default.
- Administrators can start monitoring for 5, 15, or 30 minutes.
- AJAX requests are logged while enabled.
- Non-AJAX requests are logged only when slower than the configured threshold.
- Logs are stored in custom database tables and capped by retention settings.
- CSV and JSON exports are available only to `manage_options` users.
- IP addresses are masked and request bodies, cookies, passwords, uploaded file contents, and nonce values are not logged.

## Admin

Open `Olama Tools > Performance Monitor`.

Tabs:

- Dashboard
- Module Rules
- Unknown Modules

## Data Removal

By default, uninstall leaves diagnostic data in place. To remove tables and options on uninstall, define:

```php
define('OLAMA_PERF_REMOVE_DATA_ON_UNINSTALL', true);
```
