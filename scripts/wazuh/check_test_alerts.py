#!/usr/bin/env python3
"""Check the alerts produced by a live test suite (run on the Wazuh server with sudo).

    sudo python3 check_test_alerts.py <start_utc YYYY-MM-DDTHH:MM:SS> <expectations.json> [wait-seconds]

Each expectation:
    {"name": "...", "agent": "DC01", "eventID": "4719",
     "match": {"eventdata.subjectUserName": "Administrator"},   # optional, exact field values under data.win
     "match_re": {"eventdata.targetFilename": "PSScriptPolicyTest"},  # optional, case-insensitive regex
     "expect_rule": "100510", "expect_level": 12}
"expect_rule": "none" passes when no matching event produced a custom (1005xx / 1006xx) alert.
Add "forbid": ["100602"] to fail when any of those rules fired for a matching event (e.g. a negative
test that expects the base rule but not the correlation rule on top of it).
Add "require_event": true to a "none" expectation to also require that the event reached Wazuh
(checked in archives.json): many events raise no alert at all, so "no custom alert" alone could
also mean "the event never arrived".
Exit code 0 only if every expectation passes.
"""
import json
import re
import sys
import time
from datetime import datetime, timezone

CUSTOM = ('1005', '1006')   # custom rule ID prefixes of this lab


def get(d, dotted):
    for part in dotted.split('.'):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def read_since(path, start):
    events = []
    with open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            try:
                a = json.loads(line)
            except ValueError:      # a line still being written
                continue
            if datetime.strptime(a['timestamp'], '%Y-%m-%dT%H:%M:%S.%f%z') >= start:
                events.append(a)
    return events


def matches(a, e):
    win = a.get('data', {}).get('win', {})
    if a.get('agent', {}).get('name') != e['agent'] or win.get('system', {}).get('eventID') != e['eventID']:
        return False
    return (all(get(win, k) == v for k, v in e.get('match', {}).items()) and
            all(re.search(v, str(get(win, k) or ''), re.I) for k, v in e.get('match_re', {}).items()))


start = datetime.strptime(sys.argv[1], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
with open(sys.argv[2], encoding='utf-8') as fh:
    expectations = json.load(fh)
time.sleep(int(sys.argv[3]) if len(sys.argv) > 3 else 0)

alerts = read_since('/var/ossec/logs/alerts/alerts.json', start)
archived = read_since('/var/ossec/logs/archives/archives.json', start) \
    if any(e.get('require_event') for e in expectations) else []

passed = 0
for e in expectations:
    hits = [(a['rule']['id'], a['rule']['level'], a['rule']['description']) for a in alerts if matches(a, e)]
    seen = None
    if e['expect_rule'] == 'none':
        ok = not any(r.startswith(CUSTOM) for r, _, _ in hits)
        if e.get('require_event'):
            seen = sum(1 for a in archived if matches(a, e))
            ok = ok and seen > 0
    else:
        ok = any(r == e['expect_rule'] and l == e['expect_level'] for r, l, _ in hits)
    if any(r in e.get('forbid', []) for r, _, _ in hits):
        ok = False
    passed += ok
    want = 'no custom alert' if e['expect_rule'] == 'none' else f"{e['expect_rule']}/{e['expect_level']}"
    if e.get('forbid'):
        want += ' not ' + ','.join(e['forbid'])
    got = '; '.join(sorted({f'{r}/{l}' for r, l, _ in hits})) or 'no alert'
    if seen is not None:
        got += f' ({seen} event(s) archived)'
    print(f"{'PASS' if ok else 'FAIL'}  {e['name']:<60} expected {want:<16} got {got}")
    for r, l, d in hits:
        if r.startswith(CUSTOM):
            print(f'      {d[:130]}')
            break
print(f'\n{passed}/{len(expectations)} passed')
sys.exit(0 if passed == len(expectations) else 1)
