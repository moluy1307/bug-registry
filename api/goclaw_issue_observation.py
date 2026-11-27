"""Turn independently authenticated MCP observations into operator-reviewed links.

This module is not an inbox or an HTTP endpoint. The caller must authenticate
the observation source, pin the GoClaw tenant/webhook/MCP server independently,
and provide a currently authenticated human principal and authorities.
"""
import uuid
from api.authorized_issue_link import confirm_issue_link

def confirm_observation(registry,observation,*,expected_tenant,expected_webhook,expected_server,
                        principal,membership,permission,headers,gitlab_client,reason):
    if not isinstance(observation,dict) or set(observation)!={'tenant_id','webhook_id','call_id','agent_id','server_id','tool_call_id','project_id','issue_iid'}:
        raise ValueError('invalid observation')
    try:
        for key in ('tenant_id','webhook_id','call_id','agent_id','server_id'):
            if str(uuid.UUID(observation[key]))!=observation[key]:raise ValueError('noncanonical ID')
        if (observation['tenant_id'],observation['webhook_id'],observation['server_id'])!=(expected_tenant,expected_webhook,expected_server):raise ValueError('source mismatch')
        if not isinstance(observation['tool_call_id'],str) or not 1<=len(observation['tool_call_id'])<=200:raise ValueError('invalid tool call')
        project=str(observation['project_id']);iid=str(observation['issue_iid'])
        if not project.isascii() or not project.isdecimal() or int(project)<1 or not iid.isascii() or not iid.isdecimal() or int(iid)<1:raise ValueError('invalid issue')
    except (ValueError,TypeError,KeyError,AttributeError):raise ValueError('invalid observation') from None
    with registry.connect() as db:
        row=db.execute('''SELECT i.bug_id,i.agent_id,s.actor,s.channel_id,s.buzz_event_id,s.gitlab_project_id
          FROM goclaw_durable_intents i JOIN goclaw_intent_scopes s USING (tenant_id,project_id,idempotency_key)
          WHERE i.tenant_id=%s AND i.project_id=%s AND i.call_id=%s''',
          (registry.tenant_id,registry.project_id,observation['call_id'])).fetchone()
    if not row or str(row['agent_id'])!=observation['agent_id'] or row['gitlab_project_id']!=project:
        raise ValueError('observation does not match authorized intent')
    # A different operator may confirm, but must have current permissions.
    return confirm_issue_link(registry,principal,row['channel_id'],row['buzz_event_id'],row['bug_id'],
                              project,iid,membership,permission,headers,gitlab_client,reason)

def confirm_received_observation(registry,call_id,tool_call_id,*,expected_tenant,expected_webhook,
                                 expected_server,principal,membership,permission,headers,gitlab_client,reason,
                                 expected_channel=None,expected_bug=None):
    """Confirm only a previously authenticated inbox row, never browser-supplied content.

    The source IDs and GitLab client are server-owned configuration. The
    observation remains evidence, not proof: current human authorization,
    canonical message binding and GitLab readback are rechecked by the caller.
    """
    try:
        for value in (call_id,expected_tenant,expected_webhook,expected_server):
            if not isinstance(value,str) or str(uuid.UUID(value))!=value:raise ValueError()
        if not isinstance(tool_call_id,str) or not 1<=len(tool_call_id)<=200:raise ValueError()
    except (ValueError,TypeError,AttributeError):raise ValueError('invalid observation identity') from None
    with registry.connect() as db:
        row=db.execute('''SELECT source_tenant,webhook_id,call_id,agent_id,server_id,tool_call_id,
          gitlab_project_id,issue_iid FROM mcp_observation_inbox
          WHERE tenant_id=%s AND project_id=%s AND source_tenant=%s AND webhook_id=%s
            AND server_id=%s AND call_id=%s AND tool_call_id=%s''',
          (registry.tenant_id,registry.project_id,expected_tenant,expected_webhook,expected_server,call_id,tool_call_id)).fetchone()
    if not row:raise ValueError('authenticated observation unavailable')
    if expected_channel is not None or expected_bug is not None:
        if not expected_channel or not expected_bug:raise ValueError('scope required')
        with registry.connect() as db:
            bound=db.execute('''SELECT s.channel_id,i.bug_id FROM goclaw_durable_intents i
              JOIN goclaw_intent_scopes s USING (tenant_id,project_id,idempotency_key)
              WHERE i.tenant_id=%s AND i.project_id=%s AND i.call_id=%s''',
              (registry.tenant_id,registry.project_id,call_id)).fetchone()
        if not bound or bound['channel_id']!=expected_channel or str(bound['bug_id'])!=str(expected_bug):
            raise ValueError('observation scope mismatch')
    observation={'tenant_id':str(row['source_tenant']),'webhook_id':str(row['webhook_id']),
        'call_id':str(row['call_id']),'agent_id':str(row['agent_id']),'server_id':str(row['server_id']),
        'tool_call_id':row['tool_call_id'],'project_id':row['gitlab_project_id'],'issue_iid':row['issue_iid']}
    return confirm_observation(registry,observation,expected_tenant=expected_tenant,
        expected_webhook=expected_webhook,expected_server=expected_server,principal=principal,
        membership=membership,permission=permission,headers=headers,gitlab_client=gitlab_client,reason=reason)
