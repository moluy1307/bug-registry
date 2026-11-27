"""Lab chain: authenticated callback is evidence, not authorization to dispatch."""
import importlib.util
import unittest
if importlib.util.find_spec('api.goclaw_callback_lab') is None:
    raise unittest.SkipTest('optional local lab module unavailable')
import hashlib
import hmac
import json
import os
import threading
import time
import unittest
import urllib.request
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

from registry import Registry
from security import Principal
from solution_gate import propose, verify, SolutionUnverified
from adapter_archon import dispatch
from api.goclaw_callback_lab import make_callback_server
from api.ingest_processor import processor
from server import make_server
from tests.support import hmac_headers, http, serve

DSN=os.environ.get('REGISTRY_DATABASE_URL')

@unittest.skipUnless(DSN,'isolated PostgreSQL required')
class GoClawSolutionChainTest(unittest.TestCase):
    def test_callback_then_independent_verification_and_mock_archon(self):
        project=uuid.uuid4().hex; store=Registry(DSN,'lab',project)
        bug=store.occurrence('graylog','fixture','sig')['bug_id']
        solution='fixture solution'; digest=hashlib.sha256(solution.encode()).hexdigest()
        human=Principal('lab',project,'fixture-independent-reviewer')
        revision=propose(store,bug,digest,human)
        agent,call,delivery=(str(uuid.uuid4()) for _ in range(3))
        receiver=make_callback_server(DSN,'lab',project,'fixture-goclaw',agent,b'fixture-secret',
            intents={call:{'bug_id':bug,'agent_id':agent,'solution_sha256':digest,'revision':revision}})
        threading.Thread(target=receiver.serve_forever,daemon=True).start()
        self.addCleanup(receiver.server_close); self.addCleanup(receiver.shutdown)
        callback={'call_id':call,'delivery_id':delivery,'agent_id':agent,'status':'done','output':'verified!',
                  'metadata':{'bug_id':bug,'solution_sha256':digest,'revision':revision}}
        body=json.dumps(callback).encode(); stamp=str(int(time.time()))
        signature=hmac.new(b'fixture-secret',stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
        req=urllib.request.Request('http://127.0.0.1:%s/callback' % receiver.server_port,data=body,method='POST',
            headers={'X-Webhook-Delivery-Id':delivery,'X-Webhook-Signature':'t='+stamp+',v1='+signature})
        with urllib.request.urlopen(req,timeout=5) as response: self.assertEqual(response.status,200)
        calls=[]
        class Archon:
            def start(self,key,payload): calls.append(payload); return {'run_id':'fixture-run','status':'queued'}
        payload={'solution':solution,'solution_sha256':digest}
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            with self.assertRaises(SolutionUnverified): dispatch(store,bug,Archon(),payload=payload)
            self.assertEqual(calls,[])
            verify(store,bug,digest,revision,{'summary':'Independent fixture verified reproduction and proposed change'},human)
            state,key=dispatch(store,bug,Archon(),payload=payload)
        self.assertEqual(state,'queued'); self.assertEqual(len(calls),1)
        envelope={'tenant_id':'lab','project_id':project,'source':'archon','payload':{'kind':'archon_event',
            'event_id':'fixture-done','event_time':datetime.now(timezone.utc).isoformat(),
            'data':{'dispatch_key':key,'run_id':'fixture-run','status':'failed','failure_kind':'timeout',
                    'failure_node':'reproduce-gate','sequence':2}}}
        body=json.dumps(envelope).encode(); env={'REGISTRY_WEBHOOK_ARCHON':'fixture-secret',
            'REGISTRY_WEBHOOK_ARCHON_TENANT':'lab','REGISTRY_WEBHOOK_ARCHON_PROJECT':project}
        api,stop=serve(make_server(DSN,port=0,ingest_processor=processor(DSN))); self.addCleanup(stop)
        with patch.dict(os.environ,env):
            headers=hmac_headers('fixture-secret',body,**{'X-Delivery-Id':'fixture-archon-delivery'})
            code,result=http(api+'/v1/webhooks/archon',body,headers,'POST')
        self.assertEqual((code,result['result']),(200,'processed'))
        axis=next(row for row in store.axes(bug) if row['axis']=='execution')
        self.assertEqual((axis['state'],axis['details']['failure_node']),('failed','reproduce-gate'))
