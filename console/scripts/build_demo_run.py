"""Builds public/assets/demo-run.json for the Operations theatre replay.

Source: the recorded run R-20261129034750 (docs/v1/*.events.jsonl, 405 real
requests through the deployed edge) plus the brain decisions that run
produced (README "Earlier recorded run" table, docs/v1 PDF report). Events
are slimmed (raw packets dropped) and each attacker request is labelled with
the attack it belonged to, derived from the tool's user agent.
"""
import json, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, 'docs', 'v1', 'run-R-20261129034750.events.jsonl')
OUT = os.path.join(ROOT, 'console', 'public', 'assets', 'demo-run.json')

events = [json.loads(l) for l in open(SRC, encoding='utf-8') if l.strip()]
events.sort(key=lambda e: e['seq'])
start = events[0]['ts'] - 3100  # the run started 3.1 s before the first request (report timeline)


def label(e):
    if e.get('role') == 'user':
        return 'users'
    ua = e.get('ua', '')
    if 'Nikto' in ua:
        return 'recon'
    if 'sqlmap' in ua:
        return 'sqli'
    if 'python-requests' in ua:
        return 'stuffing'
    return 'exploit'


keep = ['seq', 'ts', 'src', 'fp', 'role', 'method', 'path', 'ua', 'verdict', 'status', 'score', 'rules', 'cats', 'reason', 'compromised', 'len', 'rlen', 'login', 'login_failed', 'probe']
slim = []
for e in events:
    s = {k: e[k] for k in keep if k in e and e[k] not in (None, [], '')}
    s['attack'] = label(e)
    if e.get('resp'):
        body = e['resp'].split('\r\n\r\n', 1)[-1]
        s['body'] = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', body)).strip()[:160]
    slim.append(s)

A = lambda sec: start + int(sec * 1000)
actions = [
    {'id': 1, 'ts': A(3.8), 'kind': 'watch', 'target': '203.0.113.77', 'tier': 'P3', 'confidence': 0.452, 'incident': 'INC-0001', 'reason': 'reconnaissance: probing for exposed files',
     'evidence': ['6 probes of missing or sensitive paths in 60 s', 'attack-tool user agent seen']},
    {'id': 2, 'ts': A(17.7), 'kind': 'block-ip', 'target': '203.0.113.77', 'tier': 'P1', 'confidence': 0.925, 'incident': 'INC-0001', 'reason': 'exploit attempts from one source', 'expires': A(17.7) + 3600000,
     'evidence': ['4 request(s) blocked inline in the last 60 s', '1 attack families: sqli', 'source was on the watchlist (recon)', 'attack-tool user agent seen']},
    {'id': 3, 'ts': A(38.1), 'kind': 'challenge-fp', 'target': 'fp-01f9c0ec', 'tier': 'P2', 'confidence': 0.711, 'incident': 'INC-0002', 'reason': 'credential stuffing: one bot, many addresses', 'expires': A(38.1) + 3600000,
     'evidence': ['13 failed logins in 60 s from one client fingerprint', '13 different source addresses share that fingerprint', '100% of its logins failed']},
    {'id': 4, 'ts': A(38.1), 'kind': 'recommend-block-net', 'target': '198.51.100.0/24', 'tier': 'P2', 'confidence': 0.711, 'incident': 'INC-0002', 'needs_approval': True,
     'reason': 'most stuffing sources share one /24; a network block is wider than the brain may apply alone',
     'evidence': ['13 failed logins in 60 s from one client fingerprint', '100% of the sources are in 198.51.100.0/24']},
    {'id': 5, 'ts': A(61.4), 'kind': 'block-ip', 'target': '192.0.2.15', 'tier': 'P1', 'confidence': 0.946, 'incident': 'INC-0001', 'reason': 'exploit attempts from one source', 'expires': A(61.4) + 3600000,
     'evidence': ['3 request(s) blocked inline in the last 60 s', '3 attack families: rce, ssti, traversal', 'client fingerprint fp-27497722 matches an actor already blocked in INC-0001']},
    {'id': 6, 'ts': A(106.4), 'kind': 'contained', 'target': 'INC-0002', 'tier': 'P2', 'confidence': 0.711, 'incident': 'INC-0002', 'reason': 'attack stopped; actions verified against the event log', 'evidence': ['no hostile request from this actor for 48 s']},
    {'id': 7, 'ts': A(116.5), 'kind': 'contained', 'target': 'INC-0001', 'tier': 'P1', 'confidence': 0.946, 'incident': 'INC-0001', 'reason': 'attack stopped; actions verified against the event log', 'evidence': ['no hostile request from this actor for 46 s']},
]
out = {'run': 'R-20261129034750', 'started': start, 'source': 'recorded run through the deployed Sentinel edge, 2026-11-29', 'events': slim, 'actions': actions}
json.dump(out, open(OUT, 'w', encoding='utf-8'), separators=(',', ':'))
print(f'{OUT}: {len(slim)} events, {len(actions)} actions, {os.path.getsize(OUT) // 1024} KB')
