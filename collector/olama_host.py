"""Independent Olama host sampler. Keep output outside the web root."""
import argparse
import json
import os
import tempfile
import subprocess
import time
from pathlib import Path
from http.client import HTTPConnection

import psutil


def fpm_status(port, path):
    # cgi-fcgi speaks the pool's native protocol. Never forward service secrets.
    reply = subprocess.run(['/usr/bin/cgi-fcgi', '-bind', '-connect', '127.0.0.1:'+str(port)],
                           input=b'', capture_output=True, timeout=2, check=True,
                           env=dict(SCRIPT_NAME=path, SCRIPT_FILENAME=path, REQUEST_URI=path,
                                    REQUEST_METHOD='GET', QUERY_STRING='json',
                                    SERVER_PROTOCOL='HTTP/1.1', REMOTE_ADDR='127.0.0.1'))
    return json.loads(reply.stdout.replace(b'\r\n', b'\n').partition(b'\n\n')[2])


def sample(directory, fpm_port, fpm_path, fastcgi=None):
    first = psutil.swap_memory()
    cpu = psutil.cpu_times_percent(interval=1)
    swap = psutil.swap_memory()
    row = dict(cpu=round(max(0, 100-cpu.idle-getattr(cpu, 'iowait', 0)-getattr(cpu, 'steal', 0)), 2),
               swap_in=max(0, swap.sin-first.sin), swap_out=max(0, swap.sout-first.sout),
               swap=swap.percent, ram=psutil.virtual_memory().percent,
               disk=psutil.disk_usage(str(directory)).percent, time=int(time.time()))
    for field in ('steal', 'iowait'):
        if hasattr(cpu, field):
            row[field] = getattr(cpu, field)
    if hasattr(os, 'getloadavg'):
        row['load'] = round(os.getloadavg()[0], 2)
    if fastcgi:
        try:
            status = fpm_status(fastcgi, fpm_path)
            row.update(workers=int(status['active processes']),
                       total=int(status['total processes']), queue=int(status['listen queue']))
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
            pass
    elif fpm_port:
        connection = HTTPConnection('127.0.0.1', fpm_port, timeout=2)
        try:
            connection.request('GET', fpm_path + '?json')
            response = connection.getresponse()
            if response.status == 200:
                status = json.loads(response.read(65536))
                row.update(workers=int(status['active processes']),
                           total=int(status['total processes']), queue=int(status['listen queue']))
        except (OSError, ValueError, TypeError, KeyError):
            pass
        finally:
            connection.close()
    return row


def publish(path, row):
    try:
        history = json.loads(path.read_text(encoding='utf-8')).get('history', [])
    except (OSError, ValueError, AttributeError):
        history = []
    if not isinstance(history, list):
        history = []
    data = dict(row, history=history[-359:] + [row])
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w') as temp:
        json.dump(data, temp, separators=(',', ':'))
    os.chmod(temp.name, 0o640)
    os.replace(temp.name, path)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('--fastcgi', type=int)
    parser.add_argument('--fpm-port', type=int)
    parser.add_argument('--fpm-path', default='/status')
    parser.add_argument('--once', action='store_true')
    options = parser.parse_args()
    while True:
        start = time.monotonic()
        publish(options.file, sample(options.file.parent, options.fpm_port, options.fpm_path, options.fastcgi))
        if options.once:
            break
        time.sleep(max(0, 5 - (time.monotonic() - start)))
