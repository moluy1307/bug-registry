"""Persist bounded OCR reconciler results for a single scoped GitLab project."""
import time
import re


class OCRSync:
    def __init__(self, registry, client, *, clock=time.time, max_mrs=5):
        if type(max_mrs) is not int or not 1 <= max_mrs <= 20:
            raise ValueError('invalid OCR batch size')
        self.registry,self.client,self.clock,self.max_mrs = registry,client,clock,max_mrs

    def run_once(self):
        scope=(self.registry.tenant_id,self.registry.project_id)
        with self.registry.connect() as db:
            rows=db.execute('''SELECT m.mr_id, COALESCE(o.observed_at,0) AS last_checked FROM merge_requests m JOIN bug_merge_requests l
                ON (l.tenant_id,l.project_id,l.gitlab_project_id,l.mr_id)=
                   (m.tenant_id,m.project_id,m.gitlab_project_id,m.mr_id)
                LEFT JOIN ocr_review_status o ON (o.tenant_id,o.project_id,o.gitlab_project_id,o.mr_id)=
                   (m.tenant_id,m.project_id,m.gitlab_project_id,m.mr_id)
                WHERE m.tenant_id=%s AND m.project_id=%s AND m.gitlab_project_id=%s
                  AND m.state IN ('open','opened','merged') AND l.superseded_by_mr_id IS NULL
                GROUP BY m.mr_id,o.observed_at ORDER BY last_checked,m.mr_id LIMIT %s''',(*scope,str(self.client.project_id),self.max_mrs)).fetchall()
        count=0
        for row in rows:
            if not str(row['mr_id']).isdigit() or int(row['mr_id']) <= 0: continue
            started=self.clock()
            try:
                result=self.client.reconcile(int(row['mr_id']))
            except Exception:
                result={'state':'unknown'}
            state=result.get('state') if isinstance(result,dict) else None
            if state not in ('running','completed','failed'): state='unknown'
            if state != 'unknown' and (not isinstance(result.get('head_sha'),str)
                    or not re.fullmatch(r'[0-9a-f]{40}',result['head_sha'])
                    or type(result.get('status_id')) is not int or not 0 < result['status_id'] <= 9223372036854775807
                    or result.get('source') != 'gitlab_commit_status'):
                state='unknown'
            head=result.get('head_sha') if state != 'unknown' else None
            status_id=result.get('status_id') if state != 'unknown' else None
            with self.registry.connect() as db:
                # A late older result never overwrites evidence from a newer check.
                db.execute('''INSERT INTO ocr_review_status
                    (tenant_id,project_id,gitlab_project_id,mr_id,state,head_sha,status_id,author_id,source,observed_at,fresh_until)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'gitlab_commit_status',%s,%s)
                    ON CONFLICT (tenant_id,project_id,gitlab_project_id,mr_id) DO UPDATE SET
                    state=excluded.state,head_sha=excluded.head_sha,status_id=excluded.status_id,
                    author_id=excluded.author_id,observed_at=excluded.observed_at,fresh_until=excluded.fresh_until
                    WHERE ocr_review_status.observed_at <= excluded.observed_at''',
                    (*scope,str(self.client.project_id),str(row['mr_id']),state,head,status_id,
                     self.client.author_id,started,started+(self.client.fresh_for if state != 'unknown' else 0)))
            count+=1
        return count
