#!/usr/bin/env bash
# Run from the reviewed root-owned release bundle, outside the document root.
set -euo pipefail
set +x
umask 027
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'Run as root'; exit 1; }
getent group olama >/dev/null
/usr/bin/python3 -I -c 'import psutil'
test -x /usr/bin/cgi-fcgi
if ! id olama-metrics >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin olama-metrics
fi
install -d -m 0755 /opt/olama-monitor /var/lib/olama
install -d -m 2750 -o olama-metrics -g olama /var/lib/olama/olama.online
install -m 0644 olama_host.py olama_edge.py /opt/olama-monitor/
cat >/etc/systemd/system/olama-host.service <<'UNIT'
[Unit]
Description=Olama host and PHP pool sampler
After=network.target

[Service]
User=olama-metrics
Group=olama-metrics
ExecStart=/usr/bin/python3 -I /opt/olama-monitor/olama_host.py /var/lib/olama/olama.online/host.json --fastcgi 19001
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/olama/olama.online
ProtectHome=true
PrivateTmp=true
RestrictAddressFamilies=AF_INET AF_UNIX

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable olama-host.service
systemctl restart olama-host.service
sleep 5
runuser -u olama -- /usr/bin/python3 -I -c 'import json,time; r=json.load(open("/var/lib/olama/olama.online/host.json")); assert abs(time.time()-r["time"])<30; print("Host OK", {k:r.get(k) for k in ("cpu","ram","workers","total","queue")})'
read -r -p 'Cloudflare Zone ID (Enter for host only): ' zone
if [[ -z $zone ]]; then exit 0; fi
[[ $zone =~ ^[0-9a-f]{32}$ ]] || { echo 'Expected 32 lowercase hex digits'; exit 1; }
read -rs -p 'Zone Analytics Read token (hidden): ' token
echo
[[ $token =~ ^[a-zA-Z0-9._-]+$ ]] || { echo 'Check token format'; exit 1; }
install -d -m 0700 /etc/olama-monitor
umask 077
printf 'OLAMA_ZONE=%s\nOLAMA_TOKEN=%s\n' "$zone" "$token" >/etc/olama-monitor/edge.env
unset zone token
umask 027
cat >/etc/systemd/system/olama-edge.service <<'UNIT'
[Unit]
Description=Olama Cloudflare zone aggregates
After=network-online.target

[Service]
Type=oneshot
User=olama-metrics
Group=olama-metrics
EnvironmentFile=/etc/olama-monitor/edge.env
ExecStart=/usr/bin/python3 -I /opt/olama-monitor/olama_edge.py /var/lib/olama/olama.online/edge.json
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/olama/olama.online
ProtectHome=true
PrivateTmp=true
UNIT
cat >/etc/systemd/system/olama-edge.timer <<'UNIT'
[Unit]
Description=Olama zone poll every quarter hour

[Timer]
OnCalendar=*-*-* *:05,20,35,50:00
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now olama-edge.timer
systemctl start olama-edge.service || journalctl -u olama-edge.service -n 4 --no-pager
runuser -u olama -- /usr/bin/python3 -I -c 'import json; r=json.load(open("/var/lib/olama/olama.online/edge.json")); print("Cloudflare",r["status"],"intervals",len(r["rows"])); assert r["status"]=="OK"'
