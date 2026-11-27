"""Opt-in integration: real Graylog GELF/search, Registry and n8n/Buzz lab."""
import datetime
import json
import os
import time
import tempfile
import unittest
import urllib.request
import uuid
from pathlib import Path
from graylog_search import GraylogSearch
from graylog import ingest
from registry import Registry

@unittest.skipUnless(os.getenv('BRC_GRAYLOG_LIVE') == '1','isolated Graylog lab required')
class GraylogLiveTest(unittest.TestCase):
    def test_native_notification_creates_one_bound_alert(self):
        """Graylog itself emits the notification; no synthetic envelope is posted."""
        token=Path(os.environ['BRC_GRAYLOG_TOKEN_FILE']).read_text().strip()
        marker='BRCGRAYLOGNATIVE native-'+uuid.uuid4().hex[:12]
        now=datetime.datetime.now(datetime.timezone.utc)
        body={'version':'1.1','host':'registry-lab','short_message':marker,
              'level':3,'timestamp':now.timestamp(),'_fixture_id':marker}
        request=urllib.request.Request('http://127.0.0.1:56996/gelf',data=json.dumps(body).encode(),
            headers={'Content-Type':'application/json'},method='POST')
        with urllib.request.urlopen(request,timeout=5) as response: self.assertEqual(response.status,202)
        window={'streams':['000000000000000000000001'],
                'timerange_start':(now-datetime.timedelta(seconds=3)).isoformat(),
                'timerange_end':(now+datetime.timedelta(seconds=3)).isoformat()}
        search=GraylogSearch('http://127.0.0.1:56995',token)
        reg=Registry(os.environ['REGISTRY_DATABASE_URL'],'lab','desktop-demo')
        deadline=time.monotonic()+150; mid=None; matched=None
        while time.monotonic()<deadline:
            if mid is None:
                rows=[r for r in search.search(window,0)['messages'] if r.get('message',{}).get('fixture_id')==marker]
                if rows: mid=rows[0]['message']['gl2_message_id']
            if mid:
                with reg.connect() as db:
                    matched=db.execute('''SELECT b.bug_number,count(DISTINCT o.id) AS occurrences,
                        count(DISTINCT m.buzz_event_id) AS bindings FROM occurrences o
                        JOIN bugs b ON (b.tenant_id,b.project_id,b.id)=(o.tenant_id,o.project_id,o.bug_id)
                        LEFT JOIN message_bindings m ON (m.tenant_id,m.project_id,m.bug_id)=(b.tenant_id,b.project_id,b.id)
                        WHERE o.tenant_id=%s AND o.project_id=%s AND o.source='graylog_alert' AND o.occurrence_key=%s
                        GROUP BY b.bug_number''',('lab','desktop-demo',mid)).fetchone()
                if matched and matched['bindings']==1: break
            time.sleep(2)
        self.assertIsNotNone(matched,'native Graylog notification did not bind a Registry bug')
        self.assertEqual((matched['occurrences'],matched['bindings']),(1,1))
        # Run the real sweep against the indexed log, then verify it joins the
        # existing alert rather than creating another canonical bug.
        from graylog_sweep import Sweep
        with tempfile.TemporaryDirectory() as tmp:
            sweep=Sweep(str(Path(tmp)/'watermark.sqlite'),'lab','desktop-demo',
                '000000000000000000000001',window['timerange_start'],search,reg,
                window_seconds=6,settle_seconds=0)
            self.assertEqual(sweep.run_once(),'ok')
            with reg.connect() as db:
                result=db.execute('''SELECT count(DISTINCT o.bug_id) AS bugs,
                    count(*) FILTER (WHERE o.source='graylog') AS searched,
                    count(*) FILTER (WHERE o.source='graylog_alert') AS alerted
                    FROM occurrences o WHERE o.tenant_id=%s AND o.project_id=%s
                    AND o.occurrence_key=%s''',('lab','desktop-demo',mid)).fetchone()
            self.assertEqual((result['bugs'],result['searched'],result['alerted']),(1,1,1))
        print('Graylog native notification -> BUG-'+str(matched['bug_number'])+' -> one Buzz binding')

    def test_ingest_search_registry_n8n_buzz_and_replay(self):
        token=Path(os.environ['BRC_GRAYLOG_TOKEN_FILE']).read_text().strip()
        dsn=os.environ['REGISTRY_DATABASE_URL']; marker='lab-graylog-'+uuid.uuid4().hex
        now=datetime.datetime.now(datetime.timezone.utc); stamp=now-datetime.timedelta(minutes=5)
        body={'version':'1.1','host':'registry-lab','short_message':'TypeError: '+marker,
              'level':3,'timestamp':stamp.timestamp(),'_fixture_id':marker}
        req=urllib.request.Request('http://127.0.0.1:56996/gelf',data=json.dumps(body).encode(),
                                   headers={'Content-Type':'application/json'},method='POST')
        with urllib.request.urlopen(req,timeout=5) as response: self.assertEqual(response.status,202)
        window={'streams':['000000000000000000000001'],
                'timerange_start':(stamp-datetime.timedelta(seconds=2)).isoformat(),
                'timerange_end':(stamp+datetime.timedelta(seconds=2)).isoformat()}
        search=GraylogSearch('http://127.0.0.1:56995',token)
        deadline=time.monotonic()+45; rows=[]
        while time.monotonic()<deadline:
            rows=[r for r in search.search(window,0)['messages'] if r.get('message',{}).get('fixture_id')==marker]
            if rows: break
            time.sleep(1)
        self.assertEqual(len(rows),1,'Graylog did not index fixture in time')
        row=rows[0]; msg=row['message']; mid=msg['gl2_message_id']
        payload={'event':{'id':mid,'replay_info':window}}
        reg=Registry(dsn,'lab','desktop-demo')
        one=ingest(payload,search,reg,environment='lab')
        two=ingest(payload,search,reg,environment='lab')
        first=next(x for x in one if x['message_id']==mid); second=next(x for x in two if x['message_id']==mid)
        self.assertEqual(first['registry_result']['occurrence_id'],second['registry_result']['occurrence_id'])
        event={'event':{'id':mid,'timestamp':msg['timestamp'],'message':msg['message']},'backlog':[row],
               'text':'[Graylog lab] '+msg['message']+'\nhttp://127.0.0.1:56995/messages/'+row['index']+'/'+msg['_id']}
        event_bytes=json.dumps(event).encode()
        for _ in range(2):
            request=urllib.request.Request('http://127.0.0.1:56887/webhook/graylog-error-alert',data=event_bytes,
                headers={'Content-Type':'application/json'},method='POST')
            with urllib.request.urlopen(request,timeout=8) as response: self.assertEqual(response.status,200)
        deadline=time.monotonic()+45; matched=None
        while time.monotonic()<deadline:
            with reg.connect() as db:
                matched=db.execute('''SELECT b.bug_number, count(DISTINCT m.buzz_event_id) AS bindings,
                   count(DISTINCT o.id) FILTER (WHERE o.source='graylog') AS occurrences
                   FROM bugs b JOIN occurrences o ON (o.tenant_id,o.project_id,o.bug_id)=(b.tenant_id,b.project_id,b.id)
                   LEFT JOIN message_bindings m ON (m.tenant_id,m.project_id,m.bug_id)=(b.tenant_id,b.project_id,b.id)
                   WHERE b.tenant_id=%s AND b.project_id=%s AND b.id=%s GROUP BY b.bug_number''',
                   ('lab','desktop-demo',first['registry_result']['bug_id'])).fetchone()
            if matched and matched['bindings']==1: break
            time.sleep(.5)
        self.assertIsNotNone(matched); self.assertEqual(matched['bindings'],1); self.assertEqual(matched['occurrences'],1)
        print('Graylog real message',mid,'-> BUG-'+str(matched['bug_number']),'-> one Buzz binding')
