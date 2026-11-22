"""Private operator commands for the containment model. Run inside the private stack only.

python operator_cli.py <command> --tenant T --project P [options]

  supersede-mr --bug-id B --mr-id OLD (--superseded-by NEW | --clear) --gitlab-project-id G --actor A --reason R
  set-merge-time --gitlab-project-id G --mr-id M --merged-at RFC3339 --actor A --reason R
  replay-containment-dead-letter --job-id J --actor A --reason R
  replay-containment-fanout-dead-letter --fanout-id F --actor A --reason R

Every command needs --actor and --reason, writes an audit record, and exits non-zero with nothing
changed when it is refused. REGISTRY_DATABASE_URL selects the database.
"""
import argparse
import datetime
import os
import sys

from registry import Registry


def parse(argv):
    p = argparse.ArgumentParser(prog='operator_cli.py')
    sub = p.add_subparsers(dest='command', required=True)

    def common(name):
        s = sub.add_parser(name)
        s.add_argument('--tenant', required=True)
        s.add_argument('--project', required=True)
        s.add_argument('--actor', required=True)
        s.add_argument('--reason', required=True)
        return s
    s = common('supersede-mr')
    s.add_argument('--bug-id', required=True)
    s.add_argument('--gitlab-project-id', required=True)
    s.add_argument('--mr-id', required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument('--superseded-by')
    g.add_argument('--clear', action='store_true')
    s = common('set-merge-time')
    s.add_argument('--gitlab-project-id', required=True)
    s.add_argument('--mr-id', required=True)
    s.add_argument('--merged-at', required=True)
    s = common('replay-containment-dead-letter')
    s.add_argument('--job-id', required=True, type=int)
    s = common('replay-containment-fanout-dead-letter')
    s.add_argument('--fanout-id', required=True, type=int)
    return p.parse_args(argv)


def rfc3339(value):
    parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('merged-at needs a time zone')
    return parsed.timestamp()


def main(argv=None, dsn=None):
    args = parse(sys.argv[1:] if argv is None else argv)
    registry = Registry(dsn or os.environ['REGISTRY_DATABASE_URL'], args.tenant, args.project, inline_containment=False)
    try:
        if args.command == 'supersede-mr':
            changed = registry.supersede_merge_request(args.bug_id, args.gitlab_project_id, args.mr_id, None if args.clear else args.superseded_by, args.actor, args.reason)
        elif args.command == 'set-merge-time':
            changed = registry.set_merge_time(args.gitlab_project_id, args.mr_id, rfc3339(args.merged_at), args.actor, args.reason)
        elif args.command == 'replay-containment-dead-letter':
            changed = registry.containment.replay_dead_letter(args.job_id, args.actor, args.reason)
        else:
            changed = registry.containment.replay_dead_letter(args.fanout_id, args.actor, args.reason, 'containment_fanouts')
    except ValueError as exc:
        print('refused: %s' % exc, file=sys.stderr)
        return 2
    if not changed:
        print('refused: nothing to change', file=sys.stderr)
        return 3
    print('done')
    return 0


if __name__ == '__main__':
    sys.exit(main())
