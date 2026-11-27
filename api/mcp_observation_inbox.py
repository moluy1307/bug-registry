"""Durable receipt of authenticated MCP claims, never an issue link."""
import hashlib,json,uuid

class ObservationConflict(Exception): pass

def receive(registry,body,expected_tenant,expected_webhook,expected_agent,expected_server,expected_project):
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value:raise ValueError('duplicate key')
            value[key]=item
        return value
    data=json.loads(body,object_pairs_hook=unique)
    if not isinstance(data,dict) or set(data)!={'tenant_id','webhook_id','call_id','agent_id','server_id','tool_call_id','project_id','issue_iid'}:raise ValueError('invalid fields')
    for key in ('tenant_id','webhook_id','call_id','agent_id','server_id'):
        if not isinstance(data[key],str) or str(uuid.UUID(data[key]))!=data[key]:raise ValueError('invalid id')
    if (data['tenant_id'],data['webhook_id'],data['agent_id'],data['server_id'])!=(expected_tenant,expected_webhook,expected_agent,expected_server):raise PermissionError('source scope')
    if any(type(data[k]) is not int or not 1<=data[k]<=9223372036854775807 for k in ('project_id','issue_iid')) or str(data['project_id'])!=expected_project:raise PermissionError('project scope')
    if not isinstance(data['tool_call_id'],str) or not 1<=len(data['tool_call_id'])<=200:raise ValueError('tool call')
    digest=hashlib.sha256(body).hexdigest();scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        row=db.execute('''INSERT INTO mcp_observation_inbox
          (tenant_id,project_id,source_tenant,webhook_id,call_id,agent_id,server_id,tool_call_id,gitlab_project_id,issue_iid,body_sha256)
          VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1''',
          (*scope,data['tenant_id'],data['webhook_id'],data['call_id'],data['agent_id'],data['server_id'],data['tool_call_id'],data['project_id'],data['issue_iid'],digest)).fetchone()
        if row:return 'received'
        prior=db.execute('''SELECT body_sha256 FROM mcp_observation_inbox WHERE tenant_id=%s AND project_id=%s
          AND source_tenant=%s AND call_id=%s AND server_id=%s AND tool_call_id=%s''',
          (*scope,data['tenant_id'],data['call_id'],data['server_id'],data['tool_call_id'])).fetchone()
        if not prior or prior['body_sha256']!=digest:raise ObservationConflict()
        return 'duplicate'
