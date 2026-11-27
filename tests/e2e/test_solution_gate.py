"""Opt-in solution verification gate; actors here are lab fixtures, not GoClaw."""
import os
import hashlib
import threading
import unittest
import uuid
from unittest.mock import patch
import adapter_archon

from registry import Registry
from security import Principal
from solution_gate import propose, verify, SolutionUnverified
from adapter_archon import dispatch

DSN = os.environ.get('REGISTRY_DATABASE_URL')
PLAN_A='fixture solution A'
PLAN_B='fixture solution B'
DIGEST_A=hashlib.sha256(PLAN_A.encode('utf-8')).hexdigest()
DIGEST_B=hashlib.sha256(PLAN_B.encode('utf-8')).hexdigest()
PAYLOAD_A={'solution':PLAN_A,'solution_sha256':DIGEST_A}

@unittest.skipUnless(DSN, 'isolated PostgreSQL required')
class SolutionGateTest(unittest.TestCase):
    def setUp(self):
        self.project=uuid.uuid4().hex
        self.registry=Registry(DSN,'lab',self.project)
        self.bug=self.registry.occurrence('graylog','event','sig')['bug_id']
        self.actor=Principal('lab',self.project,'fixture-reviewer')
        self.calls=[]
        class Client:
            def start(_,key,payload):
                self.calls.append(payload)
                return {'run_id':'fixture-run','status':'queued'}
        self.client=Client()

    def test_missing_or_stale_review_never_starts_archon(self):
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            with self.assertRaises(SolutionUnverified): dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A)
            revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
            verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
            propose(self.registry,self.bug,DIGEST_B,self.actor)
            with self.assertRaises(SolutionUnverified): dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A)
            self.assertEqual(self.calls,[])

    def test_verified_exact_revision_starts_and_records_audit(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            state,key=dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A,key='fixture-key')
        self.assertEqual(state,'queued')
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.calls[0]['solution'],PLAN_A)
        with self.registry.connect() as db:
            row=db.execute('SELECT solution_revision,solution_sha256 FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',('lab',self.project,key)).fetchone()
            self.assertEqual((row['solution_revision'],row['solution_sha256']),(revision,DIGEST_A))
            events=db.execute('SELECT action FROM solution_gate_events WHERE tenant_id=%s AND project_id=%s ORDER BY id',('lab',self.project)).fetchall()
        self.assertEqual([e['action'] for e in events],['proposed','verified','dispatch'])

    def test_scope_and_evidence_must_be_valid(self):
        with self.assertRaises(ValueError): propose(self.registry,self.bug,DIGEST_A,Principal('other',self.project,'attacker'))
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        for evidence in ({},{'summary':''},{'summary':'x'*2001}):
            with self.assertRaises(ValueError): verify(self.registry,self.bug,DIGEST_A,revision,evidence,self.actor)
        with self.assertRaises(ValueError): verify(self.registry,self.bug,DIGEST_B,revision,{'summary':'x'},self.actor)

    def test_dispatch_key_cannot_be_reused_for_another_solution(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A,key='stable-key')
            with self.assertRaises(SolutionUnverified):
                dispatch(self.registry,self.bug,self.client,payload={'solution':PLAN_B,'solution_sha256':DIGEST_B},key='stable-key')
        self.assertEqual(len(self.calls),1)

    def test_unknown_policy_fails_closed(self):
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'typo'}):
            with self.assertRaises(SolutionUnverified): dispatch(self.registry,self.bug,self.client)
        self.assertEqual(self.calls,[])

    def test_dispatch_checks_exact_utf8_solution_and_rejects_extra_instructions(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        cases=[{'solution':PLAN_B,'solution_sha256':DIGEST_A},
               {'solution_sha256':DIGEST_A},
               {'solution':PLAN_A,'solution_sha256':DIGEST_A,'instructions':'different action'},
               {'solution':'x'*65537,'solution_sha256':hashlib.sha256(('x'*65537).encode()).hexdigest()}]
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            for payload in cases:
                with self.subTest(payload=payload):
                    with self.assertRaises(SolutionUnverified): dispatch(self.registry,self.bug,self.client,payload=payload)
        self.assertEqual(self.calls,[])

    def test_solution_hash_uses_exact_utf8_bytes(self):
        text='phương án\nfix'
        digest=hashlib.sha256(text.encode('utf-8')).hexdigest()
        revision=propose(self.registry,self.bug,digest,self.actor)
        verify(self.registry,self.bug,digest,revision,{'summary':'fixture verified'},self.actor)
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            with self.assertRaises(SolutionUnverified):
                dispatch(self.registry,self.bug,self.client,payload={'solution':text.replace('\n','\r\n'),'solution_sha256':digest})
            dispatch(self.registry,self.bug,self.client,payload={'solution':text,'solution_sha256':digest})
        self.assertEqual(self.calls[0]['solution'],text)

    def test_caller_cannot_change_solution_after_validation(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        payload=dict(PAYLOAD_A)
        ready=threading.Event(); resume=threading.Event(); errors=[]
        original=adapter_archon._record
        def paused_record(*args,**kwargs):
            result=original(*args,**kwargs)
            if args[4]=='start_unknown':
                ready.set()
                if not resume.wait(10): raise RuntimeError('test timed out')
            return result
        def worker():
            try: dispatch(self.registry,self.bug,self.client,payload=payload,key='mutation-race')
            except Exception as exc: errors.append(exc)
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}), patch.object(adapter_archon,'_record',side_effect=paused_record):
            thread=threading.Thread(target=worker); thread.start()
            try:
                self.assertTrue(ready.wait(10))
                payload.update(solution=PLAN_B,solution_sha256=DIGEST_B)
            finally:
                resume.set(); thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[])
        self.assertEqual(self.calls[0]['solution'],PLAN_A)
        self.assertEqual(self.calls[0]['solution_sha256'],DIGEST_A)

    def test_superseded_bug_cannot_dispatch_a_reviewed_solution(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        target=self.registry.occurrence('graylog','another-event','sig-other')['bug_id']
        with self.registry.connect() as db:
            db.execute('UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',
                       (target,'lab',self.project,self.bug))
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            with self.assertRaises(SolutionUnverified): dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A)
        self.assertEqual(self.calls,[])

    def test_concurrent_revision_and_dispatch_serialize_decision(self):
        revision=propose(self.registry,self.bug,DIGEST_A,self.actor)
        verify(self.registry,self.bug,DIGEST_A,revision,{'summary':'fixture verified'},self.actor)
        barrier=threading.Barrier(2); outcomes=[]
        def dispatch_worker():
            barrier.wait()
            try:
                dispatch(self.registry,self.bug,self.client,payload=PAYLOAD_A,key='race-key')
                outcomes.append('started')
            except SolutionUnverified: outcomes.append('blocked')
        def propose_worker():
            barrier.wait(); propose(self.registry,self.bug,DIGEST_B,self.actor)
        with patch.dict(os.environ,{'REGISTRY_SOLUTION_GATE':'required'}):
            threads=[threading.Thread(target=dispatch_worker),threading.Thread(target=propose_worker)]
            for thread in threads: thread.start()
            for thread in threads: thread.join(10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes),1)
        with self.registry.connect() as db:
            events=db.execute('SELECT action,revision FROM solution_gate_events WHERE tenant_id=%s AND project_id=%s ORDER BY id',('lab',self.project)).fetchall()
        actions=[(row['action'],row['revision']) for row in events]
        self.assertIn(('proposed',2),actions)
        if outcomes[0]=='started': self.assertLess(actions.index(('dispatch',1)),actions.index(('proposed',2)))
        else: self.assertNotIn(('dispatch',1),actions)
