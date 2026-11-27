"""Scoped, authenticated GoClaw callback inbox. No callback verifies a solution."""
import hashlib,hmac,json,re,time,uuid
import psycopg
from psycopg.types.json import Jsonb

_SIG=re.compile(r't=([0-9]{1,12}),v1=([0-9a-f]{64})')

def accept(dsn,tenant,project,agent,secret,headers,body,*,capture_draft=False):
    if not isinstance(secret,bytes) or len(secret)<32:raise ValueError('callback key must be at least 32 bytes')
    expected_agent=str(uuid.UUID(agent))
    if not isinstance(body,bytes) or not 0<len(body)<=65536:return 400,{'error':'invalid_request'}
    signatures=headers.get_all('X-Webhook-Signature') or []; deliveries=headers.get_all('X-Webhook-Delivery-Id') or []
    match=_SIG.fullmatch(signatures[0]) if len(signatures)==1 else None
    if not match or abs(time.time()-int(match.group(1)))>300:return 401,{'error':'unauthenticated'}
    expected=hmac.new(secret,match.group(1).encode()+b'.'+body,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected,match.group(2)):return 401,{'error':'unauthenticated'}
    try:
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:raise ValueError('duplicate key')
                result[k]=v
            return result
        data=json.loads(body,object_pairs_hook=unique)
        if not isinstance(data,dict) or data.get('status') not in ('done','failed'):raise ValueError()
        delivery=str(uuid.UUID(data['delivery_id']));call=str(uuid.UUID(data['call_id']))
        source=str(uuid.UUID(data['agent_id']));bug=str(uuid.UUID(data['metadata']['bug_id']))
        output=data.get('output','')
        if deliveries!=[delivery] or not isinstance(output,str):raise ValueError()
        if source!=expected_agent:return 403,{'error':'forbidden'}
    except (ValueError,TypeError,KeyError,UnicodeError,AttributeError):return 400,{'error':'invalid_request'}
    try:output_hash=hashlib.sha256(output.encode('utf-8')).hexdigest()
    except UnicodeEncodeError:return 400,{'error':'invalid_request'}
    digest=hashlib.sha256(body).hexdigest()
    draft=None
    if capture_draft and data['status']=='done':
        try:
            candidate=json.loads(output,object_pairs_hook=unique)
            if (isinstance(candidate,dict) and set(candidate)=={'solution'} and isinstance(candidate['solution'],str)
                and candidate['solution'].strip() and len(candidate['solution'].encode())<=8192):draft=candidate['solution']
        except (ValueError,UnicodeError):pass
    with psycopg.connect(dsn,connect_timeout=3) as db:
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(json_build_array(%s::text,%s::text,%s::text)::text,0))',('goclaw-inbox',tenant,project))
        previous=db.execute('''SELECT delivery_id,call_id,body_sha256 FROM goclaw_callback_inbox
          WHERE tenant_id=%s AND project_id=%s AND (delivery_id=%s OR call_id=%s)''',(tenant,project,delivery,call)).fetchall()
        if previous:
            if len(previous)==1 and str(previous[0][0])==delivery and str(previous[0][1])==call and previous[0][2]==digest:
                return 200,{'result':'duplicate'}
            return 409,{'error':'delivery_conflict'}
        db.execute('''INSERT INTO goclaw_callback_inbox (tenant_id,project_id,delivery_id,call_id,agent_id,claimed_bug_id,body_sha256,callback_status,evidence)
          VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)''',(tenant,project,delivery,call,source,bug,digest,data['status'],Jsonb({'output_sha256':output_hash})))
        if draft is not None:
            db.execute('''INSERT INTO goclaw_solution_draft (tenant_id,project_id,delivery_id,solution,solution_sha256)
              VALUES (%s,%s,%s,%s,%s)''',(tenant,project,delivery,draft,hashlib.sha256(draft.encode()).hexdigest()))
    return 200,{'result':'pending'}

def reconcile(dsn,tenant,project,limit=100):
    if type(limit) is not int or not 1<=limit<=1000:raise ValueError('invalid limit')
    with psycopg.connect(dsn,connect_timeout=3) as db:
        rows=db.execute('''SELECT i.delivery_id,i.agent_id,i.claimed_bug_id,d.agent_id,d.bug_id,i.callback_status,i.evidence
          FROM goclaw_callback_inbox i JOIN goclaw_durable_intents d
          ON (d.tenant_id,d.project_id,d.call_id)=(i.tenant_id,i.project_id,i.call_id)
          WHERE i.tenant_id=%s AND i.project_id=%s AND i.state='pending'
          ORDER BY i.received_at LIMIT %s FOR UPDATE OF i SKIP LOCKED''',(tenant,project,limit)).fetchall()
        for delivery,agent,bug,expected_agent,expected_bug,status,evidence in rows:
            matched=(agent,bug)==(expected_agent,expected_bug)
            db.execute('''UPDATE goclaw_callback_inbox SET state=%s,reconciled_at=now()
              WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s''',
              ('matched' if matched else 'rejected',tenant,project,delivery))
            if matched:
                # Record only authenticated, matched evidence. AI output is not
                # a verified root cause and a failed investigation is not a fix.
                now=time.time()
                db.execute('''INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,
                  observed_at,received_at,sequence,details,outcome) VALUES (%s,%s,%s,'investigation','',%s,
                  'goclaw',%s,%s,0,%s,'unverified')''',
                  (tenant,project,bug,'blocked' if status=='failed' else 'root_cause_unknown',now,now,
                   Jsonb({'delivery_id':str(delivery),'callback_status':status,'output_sha256':evidence.get('output_sha256','')})))
        return len(rows)
