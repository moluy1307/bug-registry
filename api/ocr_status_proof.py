"""Experimental selection of OCR evidence from an authenticated GitLab API read.

The caller must obtain the MR head and all status pages over a trusted GitLab
API, associate the project and MR independently,
and pin the OCR bot's GitLab user ID. A completed review is not a verified fix.
"""
import re

SHA = re.compile(r'^[0-9a-f]{40}$')


def select_review_status(statuses, head_sha, author_id):
    unknown = {'state':'unknown'}
    if (not isinstance(head_sha,str) or not SHA.fullmatch(head_sha)
            or type(author_id) is not int or author_id <= 0 or not isinstance(statuses,list)):
        return unknown
    matches = []
    for row in statuses:
        if not isinstance(row,dict) or row.get('name') != 'ocr-review' or row.get('sha') != head_sha:
            continue
        author = row.get('author')
        if not isinstance(author,dict) or type(author.get('id')) is not int or author['id'] != author_id:
            continue
        if type(row.get('id')) is not int or not 0 < row['id'] <= 9223372036854775807:
            return unknown
        matches.append(row)
    if not matches:
        return unknown
    latest_id = max(row['id'] for row in matches)
    latest = [row for row in matches if row['id'] == latest_id]
    if len(latest) != 1:
        return unknown
    native_status = latest[0].get('status')
    if not isinstance(native_status, str): return unknown
    state = {'pending':'running', 'running':'running', 'success':'completed', 'failed':'failed'}.get(native_status)
    if state is None:
        return unknown
    return {'state':state,'status_id':latest_id,'head_sha':head_sha,'source':'gitlab_commit_status'}
