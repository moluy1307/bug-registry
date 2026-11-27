"""Explicit, transactional SQL migration runner. Never called by the server."""
import hashlib
import argparse
import os
import pathlib
import psycopg

ROOT=pathlib.Path(__file__).resolve().parent / 'migrations'
LAB_ONLY=frozenset({'047_goclaw_callback_inbox_lab','048_goclaw_submit_claim_lab',
                    '056_goclaw_investigation_queue_lab','057_goclaw_solution_draft_lab',
                    '059_archon_gateway_lab'})
def migration_files(profile=None):
    files={}
    for up in sorted(ROOT.glob('*.up.sql')):
        name=up.name[:-7]
        down=ROOT / (name+'.down.sql')
        if not down.is_file(): raise ValueError('missing down migration: '+name)
        files[name]=(up,down)
    if len(list(ROOT.glob('*.down.sql'))) != len(files): raise ValueError('unpaired down migration')
    profile=profile if profile is not None else os.environ.get('REGISTRY_MIGRATION_PROFILE','production')
    if profile not in ('all','production'):raise ValueError('invalid migration profile')
    if profile=='production':files={name:pair for name,pair in files.items() if name not in LAB_ONLY}
    return files

def rollback_names(names, applied, target):
    names = list(names)
    if target is not None and (target not in names or target not in applied):
        raise ValueError('rollback target must be an applied migration')
    cutoff = names.index(target) + 1 if target is not None else 0
    return [name for name in reversed(names[cutoff:]) if name in applied]

def run(dsn, action, target=None, *, profile=None):
    if target is not None and action != 'down':
        raise ValueError('--to is only valid with down')
    files=migration_files(profile)
    with psycopg.connect(dsn,autocommit=True,connect_timeout=5) as db:
        db.execute("SELECT pg_advisory_lock(hashtext('registry-migrations'))")
        try:
            db.execute('CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, checksum text NOT NULL)')
            applied=dict(db.execute('SELECT name, checksum FROM schema_migrations').fetchall())
            if set(applied)-set(files): raise ValueError('unknown applied migration')
            for name,checksum in applied.items():
                if checksum != hashlib.sha256(files[name][0].read_bytes()).hexdigest(): raise ValueError('migration changed: '+name)
            if action=='status':
                for name in files: print(name, 'applied' if name in applied else 'pending')
            elif action=='up':
                for name,(up,_) in files.items():
                    if name not in applied:
                        with db.transaction():
                            db.execute(up.read_text())
                            db.execute('INSERT INTO schema_migrations VALUES (%s,%s)',(name,hashlib.sha256(up.read_bytes()).hexdigest()))
                        print('up',name)
            elif action=='down':
                for name in rollback_names(files, applied, target):
                    with db.transaction():
                        db.execute(files[name][1].read_text())
                        db.execute('DELETE FROM schema_migrations WHERE name=%s',(name,))
                    print('down',name)
            else: raise ValueError('expected up, down, or status')
        finally:
            db.execute("SELECT pg_advisory_unlock(hashtext('registry-migrations'))")

if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('up', 'down', 'status'))
    parser.add_argument('--to', dest='target')
    args = parser.parse_args()
    run(os.environ['REGISTRY_DATABASE_URL'], args.action, args.target)
