"""Conservative, bounded presentation of an authenticated Graylog alert."""
import re
import unicodedata
from urllib.parse import quote, urlsplit

from ingest.graylog import normalized_message

_LOCATION = re.compile(r'^(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:go|js|ts|tsx|jsx|py|java|cs)$')
_NODE_FRAME = re.compile(r'^\s*at (?:(?P<function>[A-Za-z_$][\w.$<>-]{0,79})\s+\()?(?:[^\s()]*/)?(?P<file>[A-Za-z0-9_.-]{1,80}\.(?:js|ts|tsx|jsx|py|java|go|cs)):(?P<line>[0-9]{1,7})(?::(?P<col>[0-9]{1,7}))?\)?\s*$')
_GO_FRAME = re.compile(r'^\s*[^\s]*[/\\](?P<file>[A-Za-z0-9_.-]{1,80}\.go):(?P<line>[0-9]{1,7})(?:\s+\+0x[0-9a-fA-F]+)?\s*$')

def safe_stack_locations(paths):
    """Keep basename only, never arguments, absolute paths or free-form text."""
    result=[]
    for raw in paths:
        if not isinstance(raw,str) or len(raw)>500:continue
        path=raw.replace('\\','/').strip()
        base=path.rsplit('/',1)[-1]
        if _LOCATION.fullmatch(base) and len(base)<=100 and base not in result:result.append(base)
        if len(result)>=10:break
    return result


def alert_title(message):
    """Return a redacted first line, never the full raw log or stack trace.

    Redaction is best effort; production use requires an approved data policy.
    """
    line = str(message).splitlines()[0] if message else ''
    line = ''.join(' ' if unicodedata.category(ch).startswith('C') else ch for ch in line)
    line = re.sub(r'(?i)\b(authorization|password|passwd|token|secret|api[_-]?key|cookie)\s*[:=]\s*\S+', r'\1=<redacted>', line)
    line = re.sub(r'(?i)\b(bearer|basic)\s+\S+', r'\1 <redacted>', line)
    line = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '<email>', line)
    line = re.sub(r'\b[A-Za-z0-9_+/=-]{24,}\b', '<redacted>', line)
    return ' '.join(normalized_message(line).split())[:240]


def safe_error_excerpt(message, extra_lines=()):
    """Best-effort redacted header + allowlisted stack locations; not raw log.

    Values, arguments, absolute paths, arbitrary lines and URL query strings are
    discarded. Header redaction remains best effort and requires an approved
    data policy before enabling on production data.
    """
    title=alert_title(message)
    result=[title] if title else []
    seen=set()
    for source in (message,*extra_lines):
        if not isinstance(source,str):continue
        for line in source.splitlines()[:100]:
            frame=_NODE_FRAME.fullmatch(line.replace('\\','/')) or _GO_FRAME.fullmatch(line)
            if not frame:continue
            name=frame.groupdict().get('function')
            location=frame.group('file')+':'+frame.group('line')
            column=frame.groupdict().get('col')
            if column:location+=':'+column
            text='  at '+(name+' (' if name else '')+location+(')' if name else '')
            if text not in seen:result.append(text);seen.add(text)
            if len(result)>=21:break
        if len(result)>=21:break
    return '\n'.join(result)[:1000]


def graylog_link(origin, index, message_id):
    """Only use explicit source IDs and a trusted, server-configured origin."""
    if not all(isinstance(v, str) and v and len(v) <= 200 for v in (origin, index, message_id)):
        return None
    try:
        u = urlsplit(origin)
        if (not u.hostname or u.username or u.password or u.path not in ('', '/') or u.query or u.fragment
                or any(c.isspace() or unicodedata.category(c).startswith('C') for c in origin)
                or (u.scheme != 'https' and not (u.scheme == 'http' and u.hostname in ('localhost', '127.0.0.1', '::1')))):
            return None
        if any(any(c.isspace() or unicodedata.category(c).startswith('C') for c in s) for s in (index, message_id)):
            return None
        return origin.rstrip('/') + '/messages/' + quote(index, safe='') + '/' + quote(message_id, safe='')
    except ValueError:
        return None
