import json,subprocess,unittest
from deploy.n8n.issue_link_node import JS

class IssueLinkNodeTest(unittest.TestCase):
    def test_signs_exact_trusted_identifiers_and_fails_closed(self):
        runner=r'''
const assert=require('assert'),crypto=require('crypto');
const run=new (Object.getPrototypeOf(async function(){}).constructor)('require','$input','$env',JSON.parse(process.argv[1]));
const env={REGISTRY_ISSUE_LINK_URL:'http://localhost/fixture',REGISTRY_ISSUE_LINK_SECRET:'fixture-secret'};
const input={all:()=>[{json:{channel_id:'channel',buzz_event_id:'root',issue_iid:'7'}}]};
(async()=>{
 let captured;
 const out=await run.call({helpers:{httpRequest:async x=>{captured=x;return {result:'linked'};}}},require,input,env);
 assert.equal(out[0].json.registry_issue_link,'linked');
 assert.equal(captured.headers['X-Signature'],crypto.createHmac('sha256',env.REGISTRY_ISSUE_LINK_SECRET).update(captured.headers['X-Timestamp']+'.'+captured.body).digest('hex'));
 assert.deepEqual(Object.keys(JSON.parse(captured.body)).sort(),['buzz_event_id','channel_id','evidence','issue_iid']);
 await assert.rejects(()=>run.call({helpers:{httpRequest:async()=>({result:'linked'})}},require,{all:()=>[{json:{issue_iid:'7'}}]},env));
 await assert.rejects(()=>run.call({helpers:{httpRequest:async()=>({result:'unknown'})}},require,input,env));
})().catch(e=>{console.error(e);process.exit(1)});
'''
        subprocess.run(['node','-e',runner,json.dumps(JS)],check=True)
