"""Generate an n8n node for a separately authenticated trusted intake workflow.

Inputs must come from trusted orchestration state, never parsed from AI output or
GitLab issue text. This node is not installed into any production workflow.
"""
import json
import sys

JS = r'''
const crypto = require('crypto');
const out = [];
for (const item of $input.all()) {
  const data = item.json || {};
  if (typeof data.channel_id !== 'string' || !data.channel_id ||
      typeof data.buzz_event_id !== 'string' || !data.buzz_event_id ||
      typeof data.issue_iid !== 'string' || !/^[1-9][0-9]*$/.test(data.issue_iid)) {
    throw Error('trusted association identifiers required');
  }
  const url = $env.REGISTRY_ISSUE_LINK_URL, secret = $env.REGISTRY_ISSUE_LINK_SECRET;
  if (!url || !secret) throw Error('issue-link integration unavailable');
  const body = JSON.stringify({channel_id:data.channel_id, buzz_event_id:data.buzz_event_id,
    issue_iid:data.issue_iid, evidence:'Trusted intake association'});
  const timestamp = String(Math.floor(Date.now()/1000));
  const signature = crypto.createHmac('sha256',secret).update(timestamp+'.'+body).digest('hex');
  const response = await this.helpers.httpRequest({method:'POST',url,body,timeout:5000,json:false,
    headers:{'Content-Type':'application/json','X-Timestamp':timestamp,'X-Signature':signature}});
  const result = typeof response === 'string' ? JSON.parse(response) : response;
  if (!result || !['linked','exists'].includes(result.result)) throw Error('issue-link not confirmed');
  out.push({json:{...data,registry_issue_link:result.result}});
}
return out;
'''.strip()+'\n'

def build():
    return {'name':'Registry trusted issue association','nodes':[{'name':'Link trusted issue',
        'type':'n8n-nodes-base.code','typeVersion':2,'position':[0,0],'parameters':{'jsCode':JS}}],
        'connections':{},'settings':{'executionOrder':'v1'}}

if __name__ == '__main__':
    json.dump(build(),sys.stdout,ensure_ascii=False,indent=2);print()
