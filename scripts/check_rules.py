#!/usr/bin/env python3
"""Offline checks of the Wazuh rules, the live-test expectations and the documentation. Standard library only.

    python scripts/check_rules.py

It cannot replace the live tests: it finds broken XML, duplicate IDs, tests that expect a rule or level that does
not exist, and numbers in the documentation that no longer match the rules.
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors, rules = [], {}

for path in sorted((ROOT / 'rules').glob('*.xml')):
    try:
        tree = ET.fromstring('<all>' + path.read_text(encoding='utf-8') + '</all>')
    except ET.ParseError as error:
        errors.append(f'{path.name}: invalid XML: {error}')
        continue
    for rule in tree.iter('rule'):
        if rule.get('id') in rules:
            errors.append(f"{path.name}: rule {rule.get('id')} is defined twice")
        rules[rule.get('id')] = rule

catalogue = (ROOT / 'docs/detections.md').read_text(encoding='utf-8')
for number, rule in rules.items():
    parent = (rule.findtext('if_matched_sid') or '').strip()
    if parent and parent not in rules:
        errors.append(f'rule {number}: parent {parent} does not exist')
    row = re.search(rf'^\| {number} \|.*$', catalogue, re.M)
    if not row:
        errors.append(f'docs/detections.md: no table row for rule {number}')
    elif rule.get('frequency') and f'`frequency="{rule.get("frequency")}"`' not in row.group(0):
        errors.append(f'docs/detections.md: rule {number} has another frequency in the rule file')

tests = 0
for path in sorted((ROOT / 'tests').glob('*.expect.json')):
    for test in json.loads(path.read_text(encoding='utf-8')):
        tests += 1
        rule = rules.get(test['expect_rule'])
        custom = test['expect_rule'].startswith(('1005', '1006'))
        if custom and rule is None:
            errors.append(f"{path.name}: {test['name']}: rule {test['expect_rule']} does not exist")
        elif custom and int(rule.get('level')) != test['expect_level']:
            errors.append(f"{path.name}: {test['name']}: level is {rule.get('level')}, not {test['expect_level']}")
        errors += [f"{path.name}: {test['name']}: forbidden rule {f} does not exist" for f in test.get('forbid', []) if f not in rules]

readme = (ROOT / 'README.md').read_text(encoding='utf-8')
for label, count in (('Custom Wazuh rules', len(rules)), ('Live detection tests', tests)):
    shown = re.search(rf'\*\*{label}\*\* \| (\d+)', readme)
    if not shown or int(shown.group(1)) != count:
        errors.append(f'README.md: "{label}" says {shown.group(1) if shown else "nothing"}, the files have {count}')

print('\n'.join(errors) or f'OK: {len(rules)} rules, {tests} live-test expectations')
sys.exit(bool(errors))
