"""Shared human decisions/observations with legacy transactional semantics."""
import hashlib,json,time
from psycopg.types.json import Jsonb
from domain.lifecycle import STATES
from membership import ALLOW,DENY
from server import _uuid,_idempotency_key,Conflict,NotFound,HUMAN_AXES

class HumanOperations:
    def __init__(self,body,headers,membership,member_check):
        self._body=body;self.headers=headers;self.membership=membership;self.member_check=member_check
    def body(self):return self._body
    def reply(self,status,value):return status,value
    def remembered(self, db, store, principal, route, subject, key, body_hash):
        """The stored response of this idempotency key, a conflict, or None for a new key."""
        scope=(store.tenant_id,store.project_id,principal.actor,route,subject,key)
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('|'.join(('idempotency',*scope)),))
        row=db.execute('SELECT body_hash,response FROM idempotency_keys WHERE tenant_id=%s AND project_id=%s AND principal=%s AND route=%s AND subject=%s AND idempotency_key=%s',scope).fetchone()
        if row is None: return None
        if row['body_hash'] != body_hash:
            raise Conflict({'code':'idempotency_conflict','existing_decision':None} if route == 'decisions' else {'code':'idempotency_conflict'})
        return dict(row['response'],result='duplicate')
    def remember(self, db, store, principal, route, subject, key, body_hash, response):
        db.execute('INSERT INTO idempotency_keys VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',
            (store.tenant_id,store.project_id,principal.actor,route,subject,key,body_hash,Jsonb(response),time.time()))
    def observation(self, store, principal, bug):
        key=_idempotency_key(self)
        raw=self.body(); data=json.loads(raw)
        if not isinstance(data,dict) or set(data) - {'axis','state','client_observed_at','details'}: raise ValueError('invalid observation')
        axis,state,details=data['axis'],data['state'],data['details']
        if axis not in HUMAN_AXES or state not in STATES[axis] or not isinstance(details,dict): raise ValueError('invalid observation')
        client_time=data.get('client_observed_at')
        if client_time is not None and (isinstance(client_time,bool) or not isinstance(client_time,(int,float))): raise ValueError('invalid client time')
        body_hash=hashlib.sha256(raw).hexdigest()
        with store.connect() as db:
            stored=self.remembered(db,store,principal,'axes',bug,key,body_hash)
            if stored is not None: return self.reply(200,stored)
            # Receive time and sequence are assigned here; the client's time is kept as information.
            sequence=db.execute("SELECT nextval('human_observation_seq') AS n").fetchone()['n']
            details=dict(details, actor=principal.actor, **({'client_observed_at':client_time} if client_time is not None else {}))
            outcome=store._axis_outcome(db,bug,axis,state,'human',time.time(),sequence,details,'')
            if outcome in ('invalid','future'): raise ValueError('observation rejected')
            response={'result':'applied' if outcome in ('applied','tie_kept') else 'stale'}
            self.remember(db,store,principal,'axes',bug,key,body_hash,response)
        return self.reply(200,response)
    def decision(self, store, principal):
        raw=self.body(); data=json.loads(raw)
        if not isinstance(data,dict) or set(data) != {'occurrence_id','bug_id','decision','evidence'}: raise ValueError('invalid decision')
        occurrence_id,bug_id=_uuid(data['occurrence_id']),_uuid(data['bug_id'])
        evidence=data['evidence']
        if data['decision'] not in ('confirm','reject') or not isinstance(evidence,dict) or not isinstance(evidence.get('reason'),str) or not evidence['reason'].strip():
            raise ValueError('invalid decision')
        if self.membership is None: return self.reply(503,{'error':'membership_unavailable'})
        scope=(store.tenant_id,store.project_id)
        with store.connect() as db:
            occurrence=db.execute('SELECT bug_id FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,occurrence_id)).fetchone()
        if not occurrence or not store.get(bug_id): raise NotFound()
        for subject in (str(occurrence['bug_id']),bug_id):
            verdict=self.member_check(self.membership.any_member,principal.actor,store.bound_channels(subject))
            if verdict == DENY: raise NotFound()
            if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
        key=_idempotency_key(self)
        body_hash=hashlib.sha256(raw).hexdigest()
        with store.connect() as db:
            stored=self.remembered(db,store,principal,'decisions',occurrence_id,key,body_hash)
            if stored is not None: return self.reply(200,stored)
            # Hold the occurrence row so a concurrent decision cannot slip between check and write.
            db.execute('SELECT 1 FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,occurrence_id))
            existing=db.execute("""SELECT occurrence_id,bug_id,decision,evidence,actor FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s
                AND (decision='confirm' OR (bug_id=%s AND decision IS NOT NULL)) ORDER BY decision='confirm' DESC LIMIT 1""",(*scope,occurrence_id,bug_id)).fetchone()
            if existing is not None:
                raise Conflict({'code':'already_decided','existing_decision':self.visible_decision(store,principal,existing,bug_id)})
            try:
                store._decide(db,occurrence_id,bug_id,data['decision'],evidence,principal,expected_occurrence_bug=occurrence['bug_id'])
            except ValueError as exc:
                if str(exc) in ('occurrence unavailable','candidate unavailable'): raise NotFound()
                if str(exc) == 'occurrence already confirmed': raise Conflict({'code':'already_decided','existing_decision':None})
                raise
            response={'result':'applied'}
            self.remember(db,store,principal,'decisions',occurrence_id,key,body_hash,response)
        return self.reply(200,response)
    def visible_decision(self, store, principal, row, checked_bug):
        """The existing decision, only when its bug is readable by the caller (else null)."""
        if str(row['bug_id']) != checked_bug and self.member_check(self.membership.any_member,principal.actor,store.bound_channels(str(row['bug_id']))) != ALLOW:
            return None
        return {'occurrence_id':str(row['occurrence_id']),'bug_id':str(row['bug_id']),'decision':row['decision'],
                'evidence':row['evidence'] or {},'actor':row['actor'] or ''}
