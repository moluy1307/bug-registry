"""Pure rendering of a status snapshot. Callers supply timestamps and evidence."""


import unicodedata
from urllib.parse import urlsplit


def _value(value):
    if value is None or value == '':
        return 'unknown'
    # External evidence is untrusted: keep it on one line and bound message size.
    clean = ''.join(' ' if unicodedata.category(ch).startswith('C') else ch for ch in str(value))
    clean = ' '.join(clean.split())
    return clean[:300] + ('…' if len(clean) > 300 else '')


def _url(value):
    if not isinstance(value, str) or len(value) > 1000 or any(ch.isspace() or unicodedata.category(ch).startswith('C') for ch in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
            return None
        return value
    except ValueError:
        return None


def _axis(axes, name):
    axis = axes.get(name) or {}
    result = _value(axis.get('state'))
    for key, label in (('reason', 'lý do'), ('evidence', 'bằng chứng'),
                       ('run_id', 'run'), ('failure_node', 'nút lỗi'), ('kind', 'loại lỗi'),
                       ('source', 'nguồn'), ('observed_at', 'thời điểm')):
        if axis.get(key):
            if key == 'run_id' and len(str(axis[key])) > 32:
                result += ' · chưa có link run'
                continue
            result += f" · {label}: {_value(axis[key])}"
    if axis.get('stale_since'):
        result += f" · stale since {_value(axis['stale_since'])}"
    return result


def render(snapshot):
    """Render the same snapshot identically, independently of collection order."""
    axes = snapshot.get('axes') or {}
    execution_state = (axes.get('execution') or {}).get('state')
    change_state = (axes.get('code_change') or {}).get('state')
    verification = (axes.get('verification') or {}).get('state')
    if snapshot.get('mr_link_review_required'):
        headline = '🟠 Cần kiểm tra liên kết MR'
    elif verification == 'suspected_regression':
        headline = '🔴 Nghi ngờ lỗi tái diễn · cần điều tra'
    elif execution_state == 'failed':
        headline = '🔴 Archon thất bại · cần kiểm tra'
    elif change_state in ('open', 'awaiting_merge') or any(m.get('state') in ('opened', 'open') for m in snapshot.get('merge_requests') or []):
        headline = '🟡 Đang chờ merge'
    elif change_state == 'merged':
        headline = '🟣 Đã merge · kiểm tra triển khai'
    elif execution_state in ('running', 'queued', 'start_unknown'):
        headline = '🔵 Đang xử lý' if execution_state != 'start_unknown' else '🟠 Chưa xác định trạng thái Archon'
    else:
        headline = '⚪ Chưa đủ dữ liệu trạng thái'
    count = snapshot.get('occurrences')
    count_label = 'chưa ghi nhận log' if count == 0 else _value(count)
    lines = [f"{_value(snapshot.get('bug_id')) if snapshot.get('bug_id') else 'Bug'} · Số lần: {count_label}"]
    if snapshot.get('first_seen') and snapshot.get('last_seen'):
        lines.append(f"Đầu tiên: {_value(snapshot['first_seen'])} · Gần nhất: {_value(snapshot['last_seen'])}")
    for name, label in (('investigation', 'Điều tra'), ('reproduction', 'Tái hiện'),
                        ('execution', 'Archon'), ('code_change', 'MR'), ('verification', 'Xác minh')):
        if axes.get(name):
            lines.append(f"**{label}:** {_axis(axes, name)}")
    archon = snapshot.get('archon_run')
    execution = axes.get('execution') or {}
    same_run = (archon and execution.get('run_id') and archon.get('run_id') == execution.get('run_id')
                and archon.get('state') == execution.get('state'))
    if same_run and archon.get('failure_kind') and not execution.get('kind'):
        lines.append(f"Loại lỗi Archon: {_value(archon['failure_kind'])}")
    if archon and not same_run:
        run_id = archon.get('run_id')
        label = f"Archon run {_value(run_id)}" if run_id and len(str(run_id)) <= 32 else 'Archon run (chưa có link)'
        line = f"{label}: {_value(archon.get('state'))}"
        if archon.get('failure_kind'):
            line += f" · loại lỗi: {_value(archon['failure_kind'])}"
        line += f" · thời điểm: {_value(archon.get('observed_at'))}"
        lines.append(line)
    issues = snapshot.get('issues') or []
    for issue in sorted(issues, key=lambda x: (str(x.get('gitlab_project_id') or ''), str(x.get('issue_iid') or '')))[:5]:
        lines.append(f"Issue {_value(issue.get('gitlab_project_id'))} #{_value(issue.get('issue_iid'))}: {_value(issue.get('state'))}")
    if len(issues) > 5:
        lines.append(f"Issue: +{len(issues) - 5} khác")
    mrs = snapshot.get('merge_requests') or []
    if snapshot.get('mr_link_review_required'):
        lines.append('⚠️ Message liên quan nhiều bug; cần xác nhận lại liên kết MR trước khi kết luận đã sửa.')
    for mr in sorted(mrs, key=lambda x: (str(x.get('gitlab_project_id') or ''), str(x.get('mr_id') or '')))[:5]:
        url = _url(mr.get('url'))
        mr_id = mr.get('mr_id')
        label = f" !{_value(mr_id)}" if mr_id and len(str(mr_id)) <= 32 else ''
        line = f"MR {_value(mr.get('gitlab_project_id'))}{label}: {_value(mr.get('state'))}"
        if url:
            line += f" · [Xem MR]({url})"
        else:
            line += ' · chưa có link'
        if mr.get('superseded_by_mr_id'):
            line += f" · thay bởi !{_value(mr['superseded_by_mr_id'])}"
        lines.append(line)
    if len(mrs) > 5:
        lines.append(f"MR: +{len(mrs) - 5} khác")
    ci = snapshot.get('ci')
    if ci:
        line = f"CI: {_value(ci.get('state'))}"
        if ci.get('pipeline_id') and len(str(ci['pipeline_id'])) <= 32:
            line += f" · pipeline {_value(ci['pipeline_id'])}"
        if ci.get('mr_id') and len(str(ci['mr_id'])) <= 32:
            line += f" · MR {_value(ci.get('gitlab_project_id'))} !{_value(ci['mr_id'])}"
        url = _url(ci.get('url'))
        if url:
            line += f" · {url}"
        lines.append(line)
    ocr = snapshot.get('ocr')
    if ocr:
        ocr_label = {'completed':'đã hoàn tất review', 'running':'đang review',
                     'failed':'review thất bại', 'unknown':'chưa xác nhận'}.get(ocr.get('state'), 'chưa xác nhận')
        if ocr.get('stale_since'):
            ocr_label = 'chưa xác nhận'
        line = f"OCR: {ocr_label}"
        if ocr.get('mr_id'):
            line += f" · MR {_value(ocr.get('gitlab_project_id'))} !{_value(ocr['mr_id'])}"
        if ocr.get('head_sha'):
            line += f" · SHA {_value(ocr['head_sha'])}"
        if ocr.get('observed_at'):
            line += f" · thời điểm {_value(ocr['observed_at'])}"
        if ocr.get('stale_since'):
            line += f" · dữ liệu cũ từ {_value(ocr['stale_since'])}"
        lines.append(line)
    deployments = snapshot.get('deployments') or []
    for deployment in sorted(deployments, key=lambda item: tuple(str(item.get(k) or '') for k in ('environment', 'state', 'stale_since'))):
        line = f"Triển khai {_value(deployment.get('environment'))}: {_value(deployment.get('state'))}"
        if deployment.get('stale_since'):
            line += f" · stale since {_value(deployment['stale_since'])}"
        lines.append(line)
    if not deployments:
        lines.append('Triển khai: chưa có dữ liệu xác nhận')
    candidates = snapshot.get('candidates') or []
    for candidate in sorted(candidates, key=lambda item: (str(item.get('bug_id') or ''), str(item.get('reason') or '')))[:3]:
        lines.append(f"Có thể trùng {_value(candidate.get('bug_id'))}: {_value(candidate.get('reason'))}")
    if len(candidates) > 3:
        lines.append(f"Có thể trùng: +{len(candidates) - 3} ứng viên khác")
    if not candidates:
        lines.append('Có thể trùng: không có ứng viên hiển thị')
    missing = [label for name, label in (('investigation', 'điều tra'), ('reproduction', 'tái hiện'),
                                        ('execution', 'Archon')) if not axes.get(name)]
    if not issues:
        missing.append('GitLab issue')
    if not mrs and not axes.get('code_change'):
        missing.append('MR')
    if not ci:
        missing.append('CI')
    if not ocr:
        missing.append('OCR')
    if missing:
        lines.append('Chưa có dữ liệu: ' + ', '.join(missing))
    if snapshot.get('ai_skip_reason'):
        lines.append(f"Lý do bỏ qua AI: {_value(snapshot['ai_skip_reason'])}")
    if snapshot.get('updated_at'):
        lines.append(f"Cập nhật: {_value(snapshot['updated_at'])}")
    # Each evidence field gets its own line so a narrow Buzz thread does not
    # turn multiple observations into one long wrapped paragraph.
    if snapshot.get('bug_id'):
        lines[0] = lines[0].replace(_value(snapshot['bug_id']), '**' + _value(snapshot['bug_id']) + '**', 1)
    lines.insert(0, '**' + headline + '**')
    return '\n\n'.join(line.replace(' · ', '\n  ') for line in lines)
