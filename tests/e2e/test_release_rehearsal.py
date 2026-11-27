"""Local release rehearsal of the registry stack, from the extracted repository to rollback and restore.

Runs only with BRC_E2E_REHEARSAL=1 (it builds an image and, the first time, the relay, ~8 minutes):

    BRC_E2E_REHEARSAL=1 python -m unittest tests/e2e/test_release_rehearsal.py -v   (from the service root)

Everything runs in compose project brc-e2e-rh, which publishes only the relay origin on loopback port
56440; the registry database stays on its internal network. The relay is built from the pinned buzz
submodule.
The steps run in order in one test, because each one starts from the state the previous one left:

1. extract the service into a new local git repository and build the image from that copy only;
2. migrations: status all pending, explicit up, nothing runs at start;
3. bring the stack up (relay, edge proxy, API, one outbox, containment and jobs process per scope) and
   check every process is running and its metrics are reachable on the monitoring network only;
4. through the public origin: capability probe, signed member read, non-member 404, replayed proof 401,
   membership check and registry metrics not public, a signed GitLab webhook applied by the jobs;
5. revocation in the relay stops access within 5 seconds;
6. relay stopped: the registry fails closed with 503; registry stopped: the edge answers 503;
7. backup, then a schema rollback of the newest migration, which loses that migration's data;
8. restore of the backup into a fresh database: the fingerprint matches and reads work again;
9. rollback of the rollout itself: the relay-only edge config, the relay still works and clients see no
   registry;
10. teardown of the project (the relay build cache volumes are kept; `rehearse.py down` removes them).
"""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
for path in (str(CORE), str(HERE)):
    if path not in sys.path:
        sys.path.insert(0, path)

import rehearse  # noqa: E402

ORIGIN = rehearse.PROXY
OWNER, MEMBER, STRANGER = ((n).to_bytes(32, 'big') for n in (4, 5, 6))
TENANT, PROJECT = 'example-tenant', 'example-project'
SERVICES = ('api', 'api-edge', 'proxy', 'relay', 'worker-example-tenant-example-project', 'worker-example-tenant-second-project',
            'containment-example-tenant-example-project', 'containment-example-tenant-second-project',
            'jobs-example-tenant-example-project', 'jobs-example-tenant-second-project')
REGISTRY_PROCESSES = tuple(s for s in SERVICES if s not in ('proxy', 'relay'))
FINGERPRINT_TABLES = ('schema_migrations', 'bugs', 'occurrences', 'channel_scopes', 'message_bindings', 'inbox', 'inbox_identities', 'deployments')


def pubkey(key):
    from coincurve import PublicKeyXOnly
    return PublicKeyXOnly.from_secret(key).format().hex()


def signed_event(key, kind, tags, content=''):
    from coincurve import PrivateKey
    public, now = pubkey(key), int(time.time())
    digest = hashlib.sha256(json.dumps([0, public, now, kind, tags, content], separators=(',', ':'), ensure_ascii=False).encode()).digest()
    return dict(pubkey=public, created_at=now, kind=kind, tags=tags, content=content, id=digest.hex(), sig=PrivateKey(key).sign_schnorr(digest).hex())


def http(method, url, body=None, headers=None, timeout=10):
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw[:1] in (b'{', b'[') else raw.decode())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors='replace')


def publish(key, kind, tags):
    """A relay event through the public origin, as a client would post it."""
    body = json.dumps(signed_event(key, kind, tags), separators=(',', ':')).encode()
    status, result = http('POST', ORIGIN + '/events', body, {'Content-Type': 'application/json', 'X-Pubkey': pubkey(key)})
    if status != 200 or not isinstance(result, dict) or result.get('accepted') is not True:
        raise AssertionError('relay refused event: %s %s' % (status, result))


def signed(key, method, path, body=b''):
    """A NIP-98 request to the registry through the public origin; returns (status, body, proof)."""
    url = ORIGIN + '/bug-registry' + path
    event = signed_event(key, 27235, [['u', url], ['method', method], ['payload', hashlib.sha256(body).hexdigest()]])
    proof = 'Nostr ' + base64.b64encode(json.dumps(event, separators=(',', ':')).encode()).decode()
    return (*http(method, url, body or None, {'Authorization': proof, 'Content-Type': 'application/json'}), proof)


def wait(predicate, seconds, step=0.5, message='condition not reached'):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except (OSError, ValueError) as exc:
            last = exc
        time.sleep(step)
    raise AssertionError('%s (last: %r)' % (message, last))


@unittest.skip('retired relay-origin proxy and /bug-registry/ route removed')
@unittest.skipUnless(os.environ.get('BRC_E2E_REHEARSAL') == '1', 'release rehearsal runs only with BRC_E2E_REHEARSAL=1')
class ReleaseRehearsal(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        busy = subprocess.run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=' + rehearse.PROJECT, '-q'],
                              capture_output=True, text=True, check=True).stdout.split()
        if busy:
            raise unittest.SkipTest('compose project %s already has containers; run rehearse.py down first' % rehearse.PROJECT)
        cls.tmp = tempfile.TemporaryDirectory(prefix='brc-e2e-rh-')
        cls.root = Path(cls.tmp.name) / 'bug-registry'
        cls.log = []

    @classmethod
    def tearDownClass(cls):
        cls.teardown()
        cls.tmp.cleanup()
        print('\n'.join(cls.log), flush=True)

    @classmethod
    def teardown(cls):
        # Remove this project's containers, their anonymous volumes, its networks and the registry volumes.
        # The relay build cache (relay-build, relay-cargo) is kept so the next rehearsal does not rebuild.
        root = cls.root if cls.root.exists() else None
        rehearse.compose('--profile', 'ops', 'rm', '-s', '-f', '-v', check=False, capture=True, root=root)
        rehearse.compose('--profile', 'build', '--profile', 'ops', 'down', '--remove-orphans', check=False, capture=True, root=root)
        for volume in ('registry-pgdata', 'graylog-state'):
            subprocess.run(['docker', 'volume', 'rm', '-f', '%s_%s' % (rehearse.PROJECT, volume)], capture_output=True)

    def note(self, line):
        self.log.append('[rehearsal] ' + line)

    def compose(self, *args, **kwargs):
        return rehearse.compose(*args, root=self.root, capture=True, **kwargs)

    def psql(self, sql):
        done = self.compose('exec', '-T', 'db', 'psql', '-U', 'registry', '-d', 'registry', '-At', '-c', sql)
        return done.stdout.strip()

    def migrate(self, *args):
        return self.compose('--profile', 'ops', 'run', '--rm', '-T', 'migrate', 'python', 'migrate.py', *args).stdout

    def fingerprint(self):
        out = {}
        for table in FINGERPRINT_TABLES:
            out[table] = self.psql("SELECT count(*) || ':' || coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '') FROM %s t" % table)
        return out

    def running(self):
        done = self.compose('ps', '--format', 'json')
        rows = [json.loads(line) for line in done.stdout.splitlines() if line.strip()]
        return {row['Service']: row['State'] for row in rows}

    def test_release_rehearsal(self):
        # 1. Extract and build from the copy only.
        import importlib.util
        spec = importlib.util.spec_from_file_location('extract', CORE / 'deploy' / 'extract.py')
        extract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(extract)
        tree, files = extract.extract(self.root)
        remotes = subprocess.run(['git', '-C', str(self.root), 'remote'], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(remotes, '')
        self.assertFalse(list(self.root.rglob('__pycache__')))
        self.note('extracted repo tree=%s files=%d, no remote' % (tree, files))
        rehearse.build_image(self.root)
        listing = subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'sh', rehearse.IMAGE, '-c', 'ls -R /app | grep -cE "^test_.*\\.py$|fixtures" ; id -u'],
                                 capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(listing, ['0', '10001'], 'image carries tests or fixtures, or runs as root')
        relay = subprocess.run(['docker', 'run', '--rm', '-v', rehearse.PROJECT + '_relay-build:/work:ro', 'caddy@sha256:af32e97399febea808609119bb21544d0265c58a02836576e32a2d082c262c17',
                                'test', '-x', '/work/buzz/target/debug/buzz-relay'], capture_output=True)
        if relay.returncode:
            self.note('relay binary missing: building it from the pinned buzz submodule')
            rehearse.compose('--profile', 'build', 'run', '--rm', 'relay-build', capture=True, timeout=5400)

        # 2. Database, then explicit migrations. Nothing else is started yet.
        self.compose('up', '-d', '--wait', 'db', timeout=300)
        status = self.migrate('status')
        self.assertTrue(status.strip() and all(line.endswith(' pending') for line in status.strip().splitlines()), status)
        applied = self.migrate('up').strip().splitlines()
        self.assertEqual(len(applied), len(status.strip().splitlines()))
        self.assertTrue(all(line.endswith(' applied') for line in self.migrate('status').strip().splitlines()))
        self.note('migrations: %d pending -> applied with an explicit run' % len(applied))

        # 3. The whole stack.
        self.compose('up', '-d', *SERVICES, timeout=600)
        wait(lambda: http('GET', ORIGIN + '/bug-registry/v1/capabilities')[0] == 200, 90, message='edge proxy not up')
        wait(lambda: all(self.running().get(s) == 'running' for s in SERVICES), 60, message='a stack process is not running')
        for service, port in (('worker-example-tenant-example-project', 56410), ('worker-example-tenant-second-project', 56411),
                              ('containment-example-tenant-example-project', 56414), ('jobs-example-tenant-example-project', 56412)):
            # Scraped from another container on the monitoring network, as Prometheus would.
            probe = 'import urllib.request as u; print(u.urlopen("http://%s:%d/metrics", timeout=5).status)' % (service, port)
            out = wait(lambda: self.compose('exec', '-T', 'jobs-example-tenant-second-project', 'python', '-c', probe, check=False).stdout.strip() == '200',
                       30, message='metrics of %s not reachable on the monitoring network' % service)
            self.assertTrue(out)
        rows = [json.loads(line) for line in self.compose('ps', '--format', 'json').stdout.splitlines() if line.strip()]
        published = {row['Service']: sorted({p['PublishedPort'] for p in row.get('Publishers') or [] if p.get('PublishedPort')}) for row in rows}
        # Only the edge publishes; the database and every registry process stay private.
        self.assertEqual({s: p for s, p in published.items() if p}, {'proxy': [int(rehearse.PORT)]})
        self.assertTrue(all(not published.get(s) for s in REGISTRY_PROCESSES))
        published = sorted(p for ports in published.values() for p in ports)
        self.note('stack up: %d processes running, metrics reachable only inside, published ports %s' % (len(SERVICES), published))

        # 4. Relay state, registry data, then the public origin.
        channel = str(uuid.uuid4())
        publish(OWNER, 9007, [['h', channel], ['name', 'rehearsal'], ['channel_type', 'stream'], ['visibility', 'open']])
        publish(OWNER, 9000, [['h', channel], ['p', pubkey(MEMBER)]])
        # The database is on an internal network with no published port; seed from a one-off container
        # of the registry image on that network, as an operator would.
        buzz_event = 'e' * 64
        seed = ('import os, time\nfrom registry import Registry\n'
                's = Registry(os.environ["REGISTRY_DATABASE_URL"], %r, %r)\ns.bind_channel(%r)\n'
                'bug = s.occurrence("graylog", "rehearsal-1", "rehearsal-signature", time.time() - 30)["bug_id"]\n'
                's.bind_message("alert-rehearsal", %r, %r, bug, time.time() - 20)\nprint(bug)\n') % (TENANT, PROJECT, channel, channel, buzz_event)
        bug = self.compose('--profile', 'ops', 'run', '--rm', '-T', 'migrate', 'python', '-c', seed).stdout.strip().splitlines()[-1]

        status, body = http('GET', ORIGIN + '/bug-registry/v1/capabilities')
        self.assertEqual((status, body), (200, {'bug_registry': True}))
        status, body, _ = signed(MEMBER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))
        self.assertEqual((status, body), (200, {'bindings': [{'tenant_id': TENANT, 'project_id': PROJECT, 'bug_id': bug}]}))
        status, body, proof = signed(MEMBER, 'GET', '/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug))
        self.assertEqual(status, 200, body)
        self.assertEqual(body['id'], bug)
        replay = http('GET', ORIGIN + '/bug-registry/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug), None, {'Authorization': proof})
        self.assertEqual(replay[0], 401, replay)
        self.assertEqual(signed(STRANGER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))[0], 404)
        self.assertEqual(signed(STRANGER, 'GET', '/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug))[0], 404)
        self.assertEqual(signed(MEMBER, 'GET', '/v1/tenants/other/projects/%s/bugs/%s' % (PROJECT, bug))[0], 404)
        self.assertEqual(http('GET', ORIGIN + '/bug-registry/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug))[0], 401)
        self.assertEqual(http('POST', ORIGIN + '/channel-membership/check', b'{}', {'Content-Type': 'application/json'})[0], 404)
        self.assertEqual(http('GET', ORIGIN + '/bug-registry/metrics')[0], 404)

        at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60))
        webhook = json.dumps({'tenant_id': TENANT, 'project_id': PROJECT, 'source': 'gitlab', 'payload': {
            'kind': 'deployment', 'gitlab_project_id': 'rehearsal', 'deployment_id': '1', 'environment': 'production', 'version': 'v1',
            'commit': 'c' * 40, 'event_time': at, 'state': 'deployed', 'native_status': 'success'}}, separators=(',', ':')).encode()
        stamp = str(int(time.time()))
        headers = {'X-Delivery-Id': 'rehearsal-deploy-1', 'X-Timestamp': stamp, 'Content-Type': 'application/json',
                   'X-Signature': hmac.new(b'fixture-rehearsal-gitlab', stamp.encode() + b'.' + webhook, hashlib.sha256).hexdigest()}
        status, receipt = http('POST', ORIGIN + '/bug-registry/v1/webhooks/gitlab', webhook, headers)
        self.assertEqual((status, receipt.get('result'), receipt.get('processing')), (200, 'processed', 'pending'), receipt)
        wait(lambda: self.psql("SELECT count(*) FROM inbox WHERE tenant_id='%s' AND processed_at IS NOT NULL" % TENANT) == '1', 30,
             message='jobs process did not apply the webhook')
        self.assertEqual(self.psql("SELECT count(*) FROM deployments WHERE tenant_id='%s'" % TENANT), '1')
        self.assertEqual(http('POST', ORIGIN + '/bug-registry/v1/webhooks/gitlab', webhook, dict(headers, **{'X-Signature': '0' * 64}))[0], 403)
        self.note('public origin: probe, member 200, non-member/cross-tenant 404, replay 401, unsigned 401, private paths 404, webhook applied by jobs')

        # 5. Revocation.
        publish(OWNER, 9001, [['h', channel], ['p', pubkey(MEMBER)]])
        start = time.monotonic()
        wait(lambda: signed(MEMBER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))[0] == 404, 5, step=0.25, message='revocation not seen within 5 s')
        self.note('revocation visible after %.2f s' % (time.monotonic() - start))
        publish(OWNER, 9000, [['h', channel], ['p', pubkey(MEMBER)]])
        wait(lambda: signed(MEMBER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))[0] == 200, 10, message='re-added member not allowed')

        # 6. Fail closed.
        self.compose('stop', 'relay')
        try:
            wait(lambda: signed(MEMBER, 'GET', '/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug))[0] == 503, 10, message='relay down did not fail closed')
        finally:
            self.compose('start', 'relay')
        wait(lambda: signed(MEMBER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))[0] == 200, 60, message='relay did not come back')
        self.compose('stop', 'api')
        try:
            status, body = http('GET', ORIGIN + '/bug-registry/v1/messages/%s/%s' % (channel, buzz_event))
            self.assertEqual((status, body), (503, {'error': 'registry_unavailable'}))
        finally:
            self.compose('start', 'api')
            self.compose('up', '-d', '--force-recreate', 'api-edge')  # it shares the API's network namespace
        wait(lambda: signed(MEMBER, 'GET', '/v1/messages/%s/%s' % (channel, buzz_event))[0] == 200, 60, message='API did not come back')
        self.note('relay down -> 503 from the registry; API down -> 503 from the edge; both recover')

        # 7. Backup, then a schema rollback of the newest migration.
        before = self.fingerprint()
        backup = Path(self.tmp.name) / 'registry.dump'
        dump = subprocess.run(['docker', 'compose', '-p', rehearse.PROJECT, '--project-directory', str(self.root / 'deploy'),
                               '-f', str(self.root / 'deploy' / 'stack.compose.yaml'), '-f', str(HERE / 'rehearsal.compose.yaml'),
                               'exec', '-T', 'db', 'pg_dump', '-U', 'registry', '-d', 'registry', '-Fc'],
                              env={**os.environ, **rehearse.ENV}, capture_output=True, check=True)
        backup.write_bytes(dump.stdout)
        self.assertGreater(len(dump.stdout), 10000)
        listed = subprocess.run(['docker', 'compose', '-p', rehearse.PROJECT, '--project-directory', str(self.root / 'deploy'),
                                 '-f', str(self.root / 'deploy' / 'stack.compose.yaml'), '-f', str(HERE / 'rehearsal.compose.yaml'),
                                 'exec', '-T', 'db', 'pg_restore', '--list'], input=dump.stdout, env={**os.environ, **rehearse.ENV}, capture_output=True, check=True)
        self.assertIn(b'TABLE DATA public bugs', listed.stdout)
        self.compose('stop', *REGISTRY_PROCESSES)
        newest = sorted(p.name[:-7] for p in (self.root / 'migrations').glob('*.up.sql'))
        self.assertEqual(self.migrate('down', '--to', newest[-2]).strip(), 'down ' + newest[-1])
        self.assertTrue(self.migrate('status').strip().endswith(newest[-1] + ' pending'))
        self.assertEqual(self.psql("SELECT count(*) FROM information_schema.tables WHERE table_name='inbox_identities'"), '0')
        self.assertEqual(self.migrate('up').strip(), 'up ' + newest[-1])
        after_cycle = self.fingerprint()
        self.assertNotEqual(after_cycle['inbox_identities'], before['inbox_identities'], 'the down step should lose its data')
        self.assertEqual({k: v for k, v in after_cycle.items() if k not in ('inbox', 'inbox_identities')},
                         {k: v for k, v in before.items() if k not in ('inbox', 'inbox_identities')})
        self.note('backup %d bytes; down %s and up again: inbox_identities %s -> %s (lost), other tables unchanged'
                  % (len(dump.stdout), newest[-1], before['inbox_identities'].split(':')[0], after_cycle['inbox_identities'].split(':')[0]))

        # 8. Restore the backup into a fresh database.
        self.compose('exec', '-T', 'db', 'psql', '-U', 'registry', '-d', 'postgres', '-c', 'DROP DATABASE registry WITH (FORCE)')
        self.compose('exec', '-T', 'db', 'createdb', '-U', 'registry', 'registry')
        subprocess.run(['docker', 'compose', '-p', rehearse.PROJECT, '--project-directory', str(self.root / 'deploy'),
                        '-f', str(self.root / 'deploy' / 'stack.compose.yaml'), '-f', str(HERE / 'rehearsal.compose.yaml'),
                        'exec', '-T', 'db', 'pg_restore', '-U', 'registry', '-d', 'registry', '--exit-on-error'],
                       input=backup.read_bytes(), env={**os.environ, **rehearse.ENV}, capture_output=True, check=True)
        self.assertEqual(self.fingerprint(), before)
        self.assertTrue(all(line.endswith(' applied') for line in self.migrate('status').strip().splitlines()))
        self.compose('start', *REGISTRY_PROCESSES)
        self.compose('up', '-d', '--force-recreate', 'api-edge')
        wait(lambda: signed(MEMBER, 'GET', '/v1/tenants/%s/projects/%s/bugs/%s' % (TENANT, PROJECT, bug))[0] == 200, 60, message='restored stack does not serve')
        wait(lambda: all(self.running().get(s) == 'running' for s in SERVICES), 30, message='a process did not restart after restore')
        self.note('restore into a fresh database: fingerprint of %d tables equal, reads served again' % len(FINGERPRINT_TABLES))

        # 9. Roll back the rollout: the pre-rollout edge config, registry processes stopped.
        self.compose('stop', *REGISTRY_PROCESSES)
        self.compose('up', '-d', '--force-recreate', '--no-deps', 'proxy', env={'BRC_PROXY_CADDYFILE': (HERE / 'relay-only.Caddyfile').as_posix()})
        wait(lambda: http('GET', ORIGIN + '/bug-registry/v1/capabilities')[0] != 0, 30, message='edge not back')
        status, body = http('GET', ORIGIN + '/bug-registry/v1/capabilities')
        self.assertFalse(status == 200 and body == {'bug_registry': True}, (status, body))
        publish(OWNER, 9000, [['h', channel], ['p', pubkey(STRANGER)]])
        self.note('rollout rolled back: relay-only edge, relay accepts events, capability probe answers %d (clients hide the marker)' % status)


if __name__ == '__main__':
    unittest.main()
