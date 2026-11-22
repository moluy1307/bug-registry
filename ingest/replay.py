"""Replay sanitized Graylog captures through a local registry and compare, per error, what the
registry shows with what the captures say happened.

Only the Graylog side exists in the samples. Code change, execution, deployment and the Buzz
binding have no sample, so the registry's view of them is reported next to "no sample", never
filled in.

Usage (local PostgreSQL only):
  python replay.py --dsn postgresql://registry:local-fixture-only@127.0.0.1:56300/registry --migrate
"""
import argparse
import collections
import json
import pathlib
import sys
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from graylog import StubClient, ingest  # noqa: E402

NOTIFICATION_BACKLOG = 5  # backlog size of both Graylog error alerts (event definitions)
LATER = datetime(2100, 1, 1, tzinfo=timezone.utc)  # captures are closed windows


def load(fixtures):
    captures = [json.loads(p.read_text(encoding='utf-8')) for p in sorted(pathlib.Path(fixtures).glob('*.json'))]
    captures.sort(key=lambda c: (c['event']['replay_info']['timerange_start'], c['event']['id']))
    return captures


def project_of(capture):
    """One registry project per Graylog stream (each alert definition reads its own stream)."""
    return 'stream_' + capture['event']['replay_info']['streams'][0][2:14]


def replay(captures, registry_for, order='event_time'):
    """Ingest every capture into its project's registry; returns the adapter groups per capture."""
    seq = list(captures) if order == 'event_time' else list(reversed(captures))
    metrics, failures, runs = {}, [], []
    for capture in seq:
        project = project_of(capture)
        groups = ingest({'event': capture['event']}, StubClient(capture['search']['messages'], 50), registry_for(project),
                        metrics=metrics, failures=failures, now=LATER)
        runs.append((capture, project, groups))
    return runs, metrics, failures


def samples_view(captures, runs):
    """What the captures say per error signature, independent of the registry."""
    rows_by_id = {}
    for c in captures:
        for r in c['search']['messages']:
            rows_by_id[r['message']['gl2_message_id']] = r['message']
    errors = collections.OrderedDict()
    for capture, project, groups in sorted(runs, key=lambda x: x[0]['event']['replay_info']['timerange_start']):
        for g in groups:
            e = errors.setdefault(g['signature'], {'project': project, 'occurrences': 0, 'messages': 0, 'alerts': set(),
                                                   'containers': set(), 'services': set(), 'versions': [], 'first': None, 'last': None,
                                                   'head': rows_by_id[g['message_id']]['message'].split(' ')[0]})
            e['occurrences'] += 1; e['messages'] += len(g['message_ids']); e['alerts'].add(capture['event']['id'])
            e['containers'].add(g.get('container')); e['services'].add(g.get('service'))
            v = g.get('image_version')
            if v and v not in e['versions']: e['versions'].append(v)
            e['first'] = g['observed_at'] if e['first'] is None else min(e['first'], g['observed_at'])
            e['last'] = g['observed_at'] if e['last'] is None else max(e['last'], g['observed_at'])
    return errors


def notification_loss(captures):
    """Messages and errors a notification alone (backlog of 5) cannot carry, per alert window."""
    out = {'windows': len(captures), 'messages': 0, 'messages_beyond_backlog': 0, 'windows_over_backlog': 0}
    for c in captures:
        n = len(c['search']['messages'])
        out['messages'] += n
        out['messages_beyond_backlog'] += max(0, n - NOTIFICATION_BACKLOG)
        out['windows_over_backlog'] += n > NOTIFICATION_BACKLOG
    return out


def registry_view(registries, runs):
    """Read back what the registry stores for each signature."""
    per_sig = collections.OrderedDict()
    for capture, project, groups in runs:
        reg = registries[project]
        for g in groups:
            res = g.get('registry_result')
            if res is None: continue
            s = per_sig.setdefault(g['signature'], {'bugs': set(), 'occurrences': set(), 'candidate_edges': 0, 'decided': 0,
                                                    'ai_true': 0, 'ai_false': 0, 'ai_reasons': collections.Counter(),
                                                    'axis_rows': 0, 'deployment_rows': 0, 'regression_candidates': 0})
            s['occurrences'].add(res['occurrence_id']); s['bugs'].add(res['bug_id'])
    for sig, s in per_sig.items():
        project = next(p for c, p, gs in runs for g in gs if g['signature'] == sig)
        reg = registries[project]
        for oid in s['occurrences']:
            ok, reason = reg.should_run_ai(oid)
            s['ai_true' if ok else 'ai_false'] += 1; s['ai_reasons'][reason] += 1
        for bid in s['bugs']:
            view = reg.get(bid)
            s['axis_rows'] += len(reg.axes(bid)); s['deployment_rows'] += len(view['deployments'])
            s['regression_candidates'] += len(view['regression_candidates'])
        with reg.connect() as db:
            rows = db.execute('SELECT count(*) AS n, count(decision) AS d FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=ANY(%s::uuid[])',
                              (reg.tenant_id, reg.project_id, sorted(s['occurrences']))).fetchone()
        s['candidate_edges'], s['decided'] = rows['n'], rows['d']
    return per_sig


def linked_components(reg, bug_ids):
    """Largest set of these bugs connected by candidate edges (what a reviewer could reach)."""
    ids = sorted(bug_ids)
    with reg.connect() as db:
        edges = db.execute('''SELECT o.bug_id AS a, c.bug_id AS b FROM candidates c JOIN occurrences o
            ON o.tenant_id=c.tenant_id AND o.project_id=c.project_id AND o.id=c.occurrence_id
            WHERE c.tenant_id=%s AND c.project_id=%s AND o.bug_id=ANY(%s::uuid[])''', (reg.tenant_id, reg.project_id, ids)).fetchall()
    parent = {i: i for i in ids}
    def find(x):
        while parent[x] != x: parent[x] = parent[parent[x]]; x = parent[x]
        return x
    for e in edges:
        a, b = str(e['a']), str(e['b'])
        if a in parent and b in parent: parent[find(a)] = find(b)
    sizes = collections.Counter(find(i) for i in ids)
    return len(sizes), max(sizes.values()) if sizes else 0


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime('%m-%d %H:%M')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--dsn', required=True)
    p.add_argument('--fixtures', default=str(HERE.parent / 'fixtures' / 'prod-replay'))
    p.add_argument('--tenant', default='replay')
    p.add_argument('--migrate', action='store_true')
    p.add_argument('--json', help='write the summary as JSON to this path')
    a = p.parse_args()
    if '127.0.0.1' not in a.dsn and 'localhost' not in a.dsn:
        raise SystemExit('replay runs against a local database only')
    from registry import Registry
    if a.migrate:
        import migrate
        migrate.run(a.dsn, 'up')
    captures = load(a.fixtures)
    summary = {'notification': notification_loss(captures)}
    for order in ('event_time', 'reversed'):
        tenant = '%s-%s' % (a.tenant, order)
        registries = {}
        def registry_for(project):
            return registries.setdefault(project, Registry(a.dsn, tenant, project))
        runs, metrics, failures = replay(captures, registry_for, order)
        again, metrics2, failures2 = replay(captures, registry_for, order)  # redelivery of every alert
        reg_view = registry_view(registries, runs)
        reg_again = registry_view(registries, again)
        summary[order] = {'metrics': metrics, 'failures': len(failures), 'redelivery_failures': len(failures2),
                          'redelivery_new_bugs': sum(len(reg_again[s]['bugs'] - reg_view[s]['bugs']) for s in reg_view),
                          'per_signature': {}}
        samples = samples_view(captures, runs)
        for sig, e in samples.items():
            r = reg_view.get(sig)
            comps = linked_components(registries[e['project']], r['bugs']) if r else (0, 0)
            summary[order]['per_signature'][sig[:12]] = {
                'project': e['project'], 'head': e['head'], 'samples_occurrences': e['occurrences'], 'samples_messages': e['messages'],
                'alerts': len(e['alerts']), 'containers': len(e['containers']), 'services': len(e['services']),
                'image_versions': len(e['versions']), 'first': iso(e['first']), 'last': iso(e['last']),
                'registry_bugs': len(r['bugs']) if r else 0, 'registry_occurrences': len(r['occurrences']) if r else 0,
                'candidate_edges': r['candidate_edges'] if r else 0, 'decided': r['decided'] if r else 0,
                'linked_groups': comps[0], 'largest_linked_group': comps[1],
                'ai_runs': r['ai_true'] if r else 0, 'ai_skips': r['ai_false'] if r else 0,
                'ai_reasons': dict(r['ai_reasons']) if r else {}, 'axis_rows': r['axis_rows'] if r else 0,
                'deployment_rows': r['deployment_rows'] if r else 0, 'regression_candidates': r['regression_candidates'] if r else 0,
            }
    fwd, rev = summary['event_time']['per_signature'], summary['reversed']['per_signature']
    summary['order_independent'] = {k: {x: v[x] for x in ('registry_bugs', 'candidate_edges', 'largest_linked_group')} for k, v in fwd.items()} == \
                                   {k: {x: v[x] for x in ('registry_bugs', 'candidate_edges', 'largest_linked_group')} for k, v in rev.items()}
    text = json.dumps(summary, indent=2, sort_keys=True)
    if a.json:
        pathlib.Path(a.json).write_text(text + '\n', encoding='utf-8')
    print(text)


if __name__ == '__main__':
    main()
