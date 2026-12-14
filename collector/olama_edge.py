"""Aggregate Cloudflare zone statistics without publishing credentials or raw events."""
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from http.client import HTTPSConnection, HTTPException
from pathlib import Path

QUERY = """
query Metrics {
  viewer { zones(filter: {zoneTag: $zone}) {
    traffic: httpRequestsAdaptiveGroups(limit: 1000, filter: {
      datetime_geq: $start, datetime_lt: $end, requestSource: "eyeball"
    }) { count dimensions { cacheStatus originResponseStatus } }
    countries: httpRequestsAdaptiveGroups(limit: 10, orderBy: [count_DESC], filter: {
      datetime_geq: $start, datetime_lt: $end, requestSource: "eyeball"
    }) { count dimensions { clientCountryName } }
    events: firewallEventsAdaptive(limit: 1000, filter: {
      datetime_geq: $start, datetime_lt: $end
    }) { action }
  } }
}
"""


def fetch(zone, token, end):
    def iso(stamp):
        return datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    if not re.fullmatch('[0-9a-f]{32}', zone) or not token:
        raise ValueError('credentials')
    query = QUERY.replace('$zone', json.dumps(zone)).replace('$start', json.dumps(iso(end-900)))
    payload = dict(query=query.replace('$end', json.dumps(iso(end))))
    conn = HTTPSConnection('api.cloudflare.com', timeout=15)
    try:
        conn.request('POST', '/client/v4/graphql', json.dumps(payload),
                     {'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('HTTP '+str(response.status))
        result = json.loads(response.read(2097152))
        if result.get('errors'):
            raise ValueError('GraphQL rejected query or permissions')
        return summarize(result['data']['viewer']['zones'][0], end)
    finally:
        conn.close()


def summarize(zone, end):
    total = origin = hits = 0
    for row in zone['traffic']:
        n, dims = row['count'], row['dimensions']
        total += n
        if dims['originResponseStatus']:
            origin += n
        if dims['cacheStatus'].lower() == 'hit':
            hits += n
    actions = Counter(e['action'] for e in zone['events'])
    countries = {g['dimensions']['clientCountryName']: g['count'] for g in zone['countries']}
    return dict(time=end, requests=total, origin=origin, hits=hits, countries=countries,
                actions=actions, mitigations=sum(actions[k] for k in
                ('block', 'challenge', 'jschallenge', 'managed_challenge')),
                capped=len(zone['events']) >= 1000 or len(zone['traffic']) >= 1000)


def run(path):
    try:
        rows = json.loads(path.read_text())['rows']
    except (OSError, KeyError, ValueError, TypeError):
        rows = []
    end = int((time.time()-300)//900)*900
    status = 'OK'
    try:
        row = fetch(os.environ['OLAMA_ZONE'], os.environ['OLAMA_TOKEN'], end)
        rows = [r for r in rows if r['time'] < end] + [row]
    except (OSError, HTTPException, ValueError, TypeError, KeyError, IndexError, AttributeError) as error:
        status = str(error) if type(error) is ValueError else type(error).__name__
        print('Cloudflare poll failed:', status, file=sys.stderr)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w') as out:
        json.dump(dict(status=status, checked=int(time.time()), rows=rows[-672:]), out)
    os.chmod(out.name, 0o640)
    os.replace(out.name, path)
    return status == 'OK'


if __name__ == '__main__':
    sys.exit(0 if run(Path(sys.argv[1])) else 1)
