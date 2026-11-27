def lock_bugs(db,scope,bug_ids,mode):
    """Row-lock bugs in id order, so callers that lock several bugs cannot deadlock each other."""
    ids=sorted({str(x) for x in bug_ids})
    if ids: db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=ANY(%s::uuid[]) ORDER BY id FOR '+mode,(*scope,ids))
