"""Independent Olama host sampler. Keep output outside the web root."""
import argparse
import json
import os
import tempfile
import time
from pathlib import Path
from http.client import HTTPConnection

import psutil


def sample(directory, fpm_port, fpm_path):
    row = dict(cpu=psutil.cpu_percent(interval=1), ram=psutil.virtual_memory().percent,
               disk=psutil.disk_usage(str(directory)).percent, time=int(time.time()))
    if fpm_port:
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
    parser.add_argument('--fpm-port', type=int)
    parser.add_argument('--fpm-path', default='/status')
    parser.add_argument('--once', action='store_true')
    options = parser.parse_args()
    while True:
        start = time.monotonic()
        publish(options.file, sample(options.file.parent, options.fpm_port, options.fpm_path))
        if options.once:
            break
        time.sleep(max(0, 10 - (time.monotonic() - start)))
