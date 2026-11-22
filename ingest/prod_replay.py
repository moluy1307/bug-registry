"""Event-time replay of the 7 sanitized production bugs from fixtures/prod-replay/gitlab."""
import json
import pathlib
from typing import Any


def _load_json(path: pathlib.Path) -> Any:
    return json.loads(path.read_text(encoding='utf-8'))


def _is_ancestor(ancestor_sha: str, head_sha: str, parent_map: dict[str, list[str]]) -> bool:
    if not ancestor_sha or not head_sha:
        return False
    if ancestor_sha == head_sha:
        return True
    seen = set()
    stack = [head_sha]
    while stack:
        cur = stack.pop()
        if cur == ancestor_sha:
            return True
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(parent_map.get(cur, []))
    return False


def replay_seven_bugs(fixture_root: pathlib.Path | str = pathlib.Path(__file__).resolve().parents[1] / 'fixtures/prod-replay/gitlab') -> list[dict]:
    root = pathlib.Path(fixture_root)
    all_files = sorted(root.rglob('*.json'))
    if not all_files:
        raise FileNotFoundError(f'No sanitized fixtures under {root}')

    # Build parent_map from all commit lists and collect deployments
    parent_map: dict[str, list[str]] = {}
    deployments: list[dict] = []
    issue_dirs: dict[str, list[pathlib.Path]] = {}

    for f in all_files:
        data = _load_json(f)
        if isinstance(data, list) and data and isinstance(data[0], dict):
            if 'parent_ids' in data[0]:
                for c in data:
                    cid = c.get('id')
                    if cid:
                        parent_map[cid] = c.get('parent_ids', [])
            elif 'deployable' in data[0] or 'environment' in data[0]:
                deployments.extend(data)
        # Group files by their 2nd-level directory (issue dir) if under issues/
        rel = f.relative_to(root)
        if len(rel.parts) >= 3:
            issue_dirs.setdefault(rel.parts[1], []).append(f)

    results = []
    for issue_key, files in sorted(issue_dirs.items()):
        notes = []
        mrs = []
        for f in files:
            data = _load_json(f)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and 'note_kind' in item:
                        notes.append(item)
                    elif isinstance(item, dict) and 'state' in item and 'iid' in item:
                        mrs.append(item)
            elif isinstance(data, dict) and 'state' in data and 'iid' in data:
                mrs.append(data)

        if not notes and not mrs:
            continue

        # Replay events in event-time order
        events = []
        for n in notes:
            events.append((n.get('created_at', ''), 'note', n))
        for mr in mrs:
            t = mr.get('merged_at') or mr.get('updated_at') or mr.get('created_at', '')
            events.append((t, 'mr', mr))
        events.sort(key=lambda x: x[0])

        investigation = 'new'
        reproduction = 'not_tried'
        execution = 'none'
        code_change = 'none'
        deployment = 'unknown'
        verification = 'unverified'
        merged_shas = []

        for _, kind, obj in events:
            if kind == 'note':
                nk = obj.get('note_kind')
                if nk == 'run_started':
                    execution = 'running'
                    investigation = 'investigating'
                elif nk == 'run_failed':
                    execution = 'failed(error)'
                    if obj.get('node') == 'reproduce-gate':
                        reproduction = 'failed(reproduce-gate)'
                elif nk == 'mr_ready':
                    reproduction = 'reproduced'
                    investigation = 'root_cause_confirmed'
                    execution = 'done'
            elif kind == 'mr':
                st = obj.get('state')
                is_rev = obj.get('is_revert_title', False)
                if st == 'merged' and not is_rev:
                    code_change = 'merged'
                    if obj.get('merge_commit_sha'):
                        merged_shas.append(obj['merge_commit_sha'])
                elif st == 'opened' and not is_rev:
                    if code_change not in ('merged', 'reverted'):
                        code_change = 'open'
                elif st == 'closed' and not is_rev:
                    if code_change == 'none':
                        code_change = 'closed_unmerged'
                # Closed-unmerged revert MR is NOT a revert

        # Check deployments by exact SHA or ancestry
        for dep in deployments:
            if dep.get('status') != 'success':
                continue
            dep_sha = dep.get('sha')
            if any(_is_ancestor(msha, dep_sha, parent_map) for msha in merged_shas):
                env_name = (dep.get('environment') or {}).get('name', 'unknown')
                deployment = f'deployed({env_name})'
                break

        results.append({
            'issue_key': issue_key,
            'axes': {
                'investigation': investigation,
                'reproduction': reproduction,
                'execution': execution,
                'code_change': code_change,
                'deployment': deployment,
                'verification': verification,
            },
            'mr_count': len(mrs),
            'note_count': len(notes),
        })

    return results
