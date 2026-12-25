"""Track B-backed browser trial: explicit synthetic authority, no fixture verdicts.

The browser records each release, then uses completed HTTP 2xx responses in the
same conversation as history. Offline exercises can simulate possible exposures.
Original submissions live in the separate, sealed audit store. Local Mode is independent.
"""
import asyncio
import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from policy.decisions import decide
from schemas.decisions import (AggregationResult, BoundAnalysis, Classification,
    CombinationRisk, DecisionRequest, DecisionResponse, DecisionOutcome, DecisionRecord, RequestContext)
from security_engine.core.models import AnalysisResult, AnalysisStatus, InputContext, InputData, InputDirection, ScopeKey
from security_engine.core.extraction import InformationAnalyzer
from security_engine.engines.classification import ClassificationPolicy, classify
from security_engine.engines.classification.models import EvidenceKind
from security_engine.synthetic_delivery.config import GraphPolicy
from security_engine.synthetic_delivery.graph_review import review_hypothetical_exposures
from security_engine.synthetic_delivery.ledger import PriorDelivery
from pilot_contract import epoch, integration_enabled, hybrid_enabled
from integration_dashboard import attach_network
from source_redaction import candidate as source_redaction_candidate

DEST = 'https://chatgpt.com'
SCOPE = ScopeKey(organization_id='synthetic-local', principal_id='external-demo-operator',
                 session_id='external-demo-possible-exposures', recipient_scope_id='chatgpt.com-synthetic-exercise')
DEST_ID = 'chatgpt.com'
POLICY_PATH = Path(__file__).with_name('integration-policy.json')


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def redact(prompt, targets):
    """Delete complete verified sensitive evidence spans; reclassify exact result.

    No claim that a marker itself is public. Deletion is deliberately conservative.
    """
    if not targets or any(not t.strip() or t not in prompt for t in targets):
        return None
    matches = []
    for t in set(targets):
        start = prompt.find(t)
        while start != -1:
            matches.append((start, start + len(t)))
            start = prompt.find(t, start + 1)
    merged = []
    for a,b in sorted(matches):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a,b))
    parts=[]; cursor=0
    for a,b in merged:
        parts.append(prompt[cursor:a]); cursor=b
    parts.append(prompt[cursor:])
    result = ''.join(parts).strip()
    # A punctuation-only remainder is not a public statement.
    if not result or not any(c.isalnum() for c in result) or any(t in result for t in targets):
        return None
    return result if result != prompt else None


@dataclass
class Review:
    response: DecisionResponse
    request_id: str
    generation: str
    evidence: dict
    approved: AnalysisResult | None = field(default=None, repr=False)
    source: str | None = None


class UnverifiedHistory(ValueError):
    pass


class Journal:
    _thread_rows = """FROM possible_exposures p JOIN decisions d ON d.id=p.id
                      WHERE p.principal=? AND json_extract(d.details,'$.thread_id')=?"""

    def __init__(self, path, scope=SCOPE, cipher=None):
        self.scope, self.cipher = scope, cipher
        self.path = Path(path)
        if self.path.is_symlink(): raise ValueError('unsafe_journal')
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if self.path.stat().st_uid != os.getuid() or self.path.stat().st_mode & 0o077:
            raise ValueError('unsafe_journal')
        with self.connect() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY, at TEXT NOT NULL, action TEXT NOT NULL,
                reason TEXT NOT NULL, details TEXT NOT NULL, state TEXT NOT NULL
              );
              CREATE TABLE IF NOT EXISTS possible_exposures (
                id TEXT PRIMARY KEY, at TEXT NOT NULL, policy_hash TEXT NOT NULL,
                source TEXT NOT NULL, analysis TEXT NOT NULL,
                FOREIGN KEY(id) REFERENCES decisions(id)
              );
            ''')
            if 'principal' not in {r[1] for r in db.execute('PRAGMA table_info(possible_exposures)')}:
                db.execute("ALTER TABLE possible_exposures ADD COLUMN principal TEXT NOT NULL DEFAULT 'external-demo-operator'")
            db.execute("UPDATE decisions SET state='NOT_RELEASED' WHERE state='AWAITING_RELEASE'")
    def connect(self):
        db=sqlite3.connect(self.path, timeout=3)
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        return db
    def record(self, review):
        state='AWAITING_RELEASE' if review.response.action in ('ALLOW','MASK') else 'UI_WITHHELD'
        with self.connect() as db:
            db.execute('INSERT INTO decisions VALUES (?,?,?,?,?,?)',(
                review.request_id, datetime.now(UTC).isoformat(), review.response.action,
                review.response.reason_code, json.dumps(review.evidence,ensure_ascii=False), state))
    def history(self, policy_hash):
        with self.connect() as db:
            rows=db.execute('SELECT id,at,policy_hash,source,analysis FROM possible_exposures WHERE principal=? ORDER BY at,id LIMIT 101',
                            (self.scope.principal_id,)).fetchall()
        return self._deliveries(rows, policy_hash, self.scope.session_id)

    def _deliveries(self, rows, policy_hash, session_id):
        if len(rows)>100 or any(x[2]!=policy_hash for x in rows):
            raise ValueError('history_limit_or_policy_changed')
        result=[]
        for rid,at,_,source,raw in rows:
            if self.cipher:
                raw = self.cipher.decrypt(raw)
            a=AnalysisResult.model_validate_json(raw)
            if str(a.input.context.request_id)!=rid or a.input.context.organization_id!=self.scope.organization_id or a.input.context.principal_id!=self.scope.principal_id or a.input.context.session_id!=session_id or a.input.context.destination_id!=DEST_ID:
                raise ValueError('history_scope_mismatch')
            result.append(PriorDelivery(rid, source, str(a.metadata.analysis_id), a, datetime.fromisoformat(at)))
        return result

    def confirmed_history(self, policy_hash, thread, current):
        with self.connect() as db:
            rows = db.execute('SELECT p.id,p.at,p.policy_hash,p.source,p.analysis,d.action ' +
                              self._thread_rows + ' ORDER BY p.rowid LIMIT 101',
                              (self.scope.principal_id, thread)).fetchall()
        if (len(rows)>100 or (current==thread and rows)
                or (current!=thread and (not rows or rows[0][0]!=thread))):
            raise UnverifiedHistory('history_unverified')
        items = [dict(request_id=row[0], action=row[5], network=[]) for row in rows]
        attach_network(self.path.parent, items, conversation_only=True)
        confirmed = []
        for row, item in zip(rows, items):
            # A prepare request or response headers alone do not establish delivery.
            terminal = [e for e in item['network'] if e.get('outcome') in
                        ('UPSTREAM_RESPONDED','UPSTREAM_UNCONFIRMED','NOT_FORWARDED')]
            if len(terminal)!=1:
                raise UnverifiedHistory('delivery_pending')
            event = terminal[0]
            if event['outcome']=='NOT_FORWARDED':
                continue
            status = event.get('status')
            if event['outcome']!='UPSTREAM_RESPONDED' or type(status) is not int:
                raise UnverifiedHistory('delivery_pending')
            if 200 <= status < 300:
                confirmed.append(row[:5])
        return self._deliveries(confirmed, policy_hash, thread), len(rows)

    def release(self, review, policy_hash):
        if review.approved is None or review.source is None: raise ValueError('missing_release_evidence')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT state FROM decisions WHERE id=?',(review.request_id,)).fetchone()
            if row!=('AWAITING_RELEASE',): raise ValueError('release_replay')
            thread = review.evidence.get('thread_id')
            if thread is not None:
                if review.approved.input.context.session_id != thread:
                    raise ValueError('history_scope_mismatch')
                count = db.execute('SELECT COUNT(*) '+self._thread_rows, (self.scope.principal_id,thread))
            else:
                count = db.execute('SELECT COUNT(*) FROM possible_exposures WHERE principal=?', (self.scope.principal_id,))
            if count.fetchone()[0]!=review.evidence.get('prior_possible_exposures'):
                raise ValueError('history_changed')
            raw = review.approved.model_dump_json()
            if self.cipher:
                raw = self.cipher.encrypt(raw.encode())
            db.execute('INSERT INTO possible_exposures(id,at,policy_hash,source,analysis,principal) VALUES (?,?,?,?,?,?)',(
                review.request_id,datetime.now(UTC).isoformat(),policy_hash,review.source,raw,self.scope.principal_id))
            db.execute("UPDATE decisions SET state='POSSIBLE_EXPOSURE' WHERE id=?",(review.request_id,))
    def abandon(self, rid):
        with self.connect() as db:
            db.execute("UPDATE decisions SET state='NOT_RELEASED' WHERE id=? AND state='AWAITING_RELEASE'",(rid,))


class TrackBBridge:
    def __init__(self, state, analyze, *, policy_path=POLICY_PATH, semantic_client_factory=None, audit=None):
        self.state=Path(state); self.analyze=analyze
        self.policy=ClassificationPolicy.model_validate_json(Path(policy_path).read_bytes())
        if self.policy.organization_id!=SCOPE.organization_id or self.policy.policy_id!='browser-external-synthetic-demo':
            raise ValueError('not_external_synthetic_policy')
        self.policy_hash=digest(self.policy.model_dump_json())
        self.scope = SCOPE.model_copy(update={'principal_id': audit.device['principal_id']}) if audit else SCOPE
        self.scoped_history = audit is not None
        self.journal=Journal(self.state/'integration.sqlite3', self.scope, audit.cipher if audit else None)
        self.graph=GraphPolicy(restricted_predicates=('operating_schedule',), synthetic_name_identity=True)
        self.semantic_client_factory=semantic_client_factory
        self.lock=asyncio.Lock()
    async def evaluate(self,prompt,generation,*,request_id=None,thread_id=None):
        rid=request_id or str(uuid4()); started=time.monotonic()
        scope = self.scope
        evidence={'engine':'Track B 1.7.8','policy':self.policy.policy_id,'policy_hash':self.policy_hash,
                  'authority':'operator-attested synthetic external exercise only', 'history_basis':'possible_exposures_hypothetical',
                  'destination':DEST_ID,'model':getattr(self,'model',None),'original_grade':None,'replacement_grade':None,'graph':None}
        approved=None; source=None
        diagnostics={}
        response=DecisionResponse(action='HOLD',reason_code='integration_unavailable')
        async def extract(body):
            inp=InputData(input_id=uuid4(),text=body,context=InputContext(
                request_id=UUID(rid),direction=InputDirection.INPUT,organization_id=scope.organization_id,
                principal_id=scope.principal_id,session_id=scope.session_id,destination_id=DEST_ID,received_at=datetime.now(UTC)))
            # Production analyzer can return sanitized trace metadata; injected
            # test/legacy analyzers may keep returning AnalysisResult only.
            observed=await self.analyze(inp)
            if isinstance(observed,tuple):
                result,trace=observed
                diagnostics[str(result.metadata.analysis_id)]=trace
            else:
                result=observed
            if result.input!=inp: raise ValueError('analysis_input_mismatch')
            return result,classify(result,self.policy)
        def summary(analysis, classification):
            return {'analysis_id':str(analysis.metadata.analysis_id),'status':analysis.status.value,
                    'analyzer_version':analysis.metadata.analyzer_version,'entities':len(analysis.entities),
                    'statements':len(analysis.statements),'predicates':sorted({s.predicate for s in analysis.statements}),
                    'rules':sorted({e.rule_id for e in classification.evidence}),
                    'issues':[x.value for x in analysis.issues],
                    # Classification contract contains rule IDs and source coordinates,
                    # not raw values or text. Keep no restricted original body.
                    'classification':classification.model_dump(mode='json'),
                    'statement_predicates':{str(s.statement_id):s.predicate for s in analysis.statements},
                    'diagnostics':diagnostics.get(str(analysis.metadata.analysis_id))}
        try:
            async with self.lock, asyncio.timeout(180):
                if not integration_enabled(self.state) or epoch(self.state)!=generation: raise ValueError('mode_changed')
                if thread_id is not None:
                    scope = self.scope.model_copy(update={'session_id':thread_id})
                    evidence.update(thread_id=thread_id, history_basis='proxy_http_2xx')
                    history, release_count = self.journal.confirmed_history(self.policy_hash,thread_id,rid)
                    evidence['prior_confirmed_deliveries'] = len(history)
                elif self.scoped_history:
                    raise UnverifiedHistory('history_unverified')
                else:
                    history=self.journal.history(self.policy_hash)
                    release_count=len(history)
                for previous in history:
                    checked=classify(previous.analysis,self.policy)
                    if checked.recommended_grade!='O' or checked.review_required or len(checked.evidence)!=1 or checked.evidence[0].rule_id!=previous.source_id:
                        raise ValueError('history_public_proof_mismatch')
                evidence['prior_possible_exposures']=release_count
                original, classification=await extract(prompt)
                evidence['model']=getattr(self,'model',None)
                grade=classification.recommended_grade
                evidence['original_grade']=grade
                evidence['original']=summary(original,classification)
                request=DecisionRequest(request_id=rid,destination=DEST,prompt=prompt)
                authority=RequestContext(request_id=rid,principal_id=scope.principal_id,session_id=scope.session_id,permissions=frozenset({'external_llm.send'}))
                bindings={}
                async def bind(analysis, classified, version, targets=()):
                    nonlocal approved, source
                    g=classified.recommended_grade
                    if g is None: return
                    effective=None; risk=None
                    if g=='O' and analysis.status is AnalysisStatus.SUCCESS and not classified.review_required:
                        matches=[e for e in classified.evidence if e.kind is EvidenceKind.PUBLIC_APPROVAL]
                        if len(matches)==1:
                            source_id=matches[0].rule_id
                            hybrid=self.semantic_client_factory if hybrid_enabled(self.state) else None
                            graph=await review_hypothetical_exposures(self.graph,scope,source_id,analysis,history,datetime.now(UTC),semantic_client_factory=hybrid,semantic_seconds=40)
                            evidence['graph']=graph.summary()
                            evidence['related_analysis_ids']=[x.analysis_id for x in graph.matches]
                            evidence['related_requests']=[{'request_id':x.event_id,'analysis_id':x.analysis_id} for x in graph.matches]
                            if graph.status in ('clear','block'):
                                effective='O' if graph.status=='clear' else 'C'
                                risk=CombinationRisk(detected=graph.status=='block',related_analysis_ids=[x.analysis_id for x in graph.matches])
                                if effective=='O': approved,source=analysis,source_id
                    bindings[(version,analysis.input.text)]=BoundAnalysis(body_version=version,prompt=analysis.input.text,
                        confirmed_original_grade=g,mask_targets=targets,result=AggregationResult(schema_version='0.1',
                        request_id=rid,analysis_id=str(analysis.metadata.analysis_id),principal_id=scope.principal_id,
                        session_id=scope.session_id,direction='input',destination_id=DEST_ID,analysis_status=analysis.status.value,
                        classification=Classification(original_grade=g,effective_grade=effective),combination_risk=risk))
                # Existing policy remains the default. A separate bounded
                # source-redaction path does not pretend the original is complete.
                # For a recognized standalone clause, even incomplete/omitted S
                # extraction can propose deletion; the *replacement* still needs
                # fresh model extraction, full O authority and the same graph check.
                candidate=source_redaction_candidate(original,classification,self.policy)
                if candidate is not None:
                    evidence['mask_recovery']={
                        'method':'standalone_source_clause_deletion',
                        'original_model_grade':grade,
                        'original_analysis_status':original.status.value,
                        'source_grade':'S',
                        'source_spans':[{'start':a,'end':b,'rule_id':rule} for a,b,rule in candidate.spans],
                        'status':'candidate_only'}
                    evidence['original_grade']='S'
                    evidence['mask_target_count']=len(candidate.spans)
                    masked, masked_grade=await extract(candidate.replacement)
                    evidence['replacement_grade']=masked_grade.recommended_grade
                    evidence['replacement']=summary(masked,masked_grade)
                    # Treat the replacement as a new exact input to the existing
                    # DIFC policy, not as an allowed original. The journal and
                    # proxy bind the final version 2 body to the same request ID.
                    await bind(masked,masked_grade,2)
                    replacement_request=DecisionRequest(request_id=rid,destination=DEST,prompt=candidate.replacement)
                    def replacement_binding(version,body):
                        entry=bindings.get((2,body))
                        return entry.model_copy(update={'body_version':1}) if version==1 and entry is not None else None
                    checked=decide(replacement_request,authority,replacement_binding,
                        destination_registry={DEST:(DEST_ID,'external_llm.send')})
                    if (checked.response.action=='ALLOW' and approved is not None
                            and masked.metadata.analysis_id!=original.metadata.analysis_id
                            and masked.input.input_id!=original.input.input_id
                            and approved.input.text==candidate.replacement):
                        response=DecisionResponse(action='MASK',reason_code='replacement_approved',masked_prompt=candidate.replacement)
                        evidence['mask_recovery']['status']='replacement_approved'
                    else:
                        # No open-grade proof means no grant. Preserve actual
                        # combination blocks and confirmed replacement restrictions.
                        reason=checked.response.reason_code if checked.response.action in ('BLOCK','HOLD') else 'mask_replacement_unverified'
                        if checked.response.action!='BLOCK':
                            if masked.status is not AnalysisStatus.SUCCESS: reason='mask_replacement_analysis_incomplete'
                            elif masked_grade.recommended_grade is None: reason='mask_replacement_classification_unresolved'
                        response=DecisionResponse(action='BLOCK' if checked.response.action=='BLOCK' else 'HOLD',reason_code=reason)
                        evidence['mask_recovery']['status']='replacement_withheld'
                    outcome=DecisionOutcome(response=response,record=DecisionRecord(
                        request_id=rid,policy_id='difc-synthetic-source-redaction-v1',action=response.action,
                        reason_code=response.reason_code,original_body_version=1,original_grade='S',
                        replacement_body_version=2,replacement_original_grade=masked_grade.recommended_grade,
                        replacement_effective_grade=checked.record.effective_grade))
                else:
                    targets=()
                    if grade=='S' and original.status is AnalysisStatus.SUCCESS:
                        # Original evidence-driven route; no partial-analysis bypass.
                        if classification.evidence and all(e.kind is EvidenceKind.STATEMENT and e.grade=='S' for e in classification.evidence):
                            targets=tuple(dict.fromkeys(prompt[s.start:s.end] for e in classification.evidence for s in e.source_spans))
                        replacement=redact(prompt,targets)
                        if replacement is None: targets=()
                        else:
                            masked, masked_grade=await extract(replacement)
                            evidence['replacement_grade']=masked_grade.recommended_grade
                            evidence['replacement']=summary(masked,masked_grade)
                            evidence['mask_target_count']=len(targets)
                            await bind(masked,masked_grade,2)
                    await bind(original,classification,1,targets)
                    outcome=decide(request,authority,lambda version,body:bindings.get((version,body)),
                        allow_original_mask=True,destination_registry={DEST:(DEST_ID,'external_llm.send')},masker=redact)
                    response=outcome.response
                    if grade is None and response.action=='HOLD':
                        response=DecisionResponse(action='HOLD',reason_code='classification_unresolved' if original.status is AnalysisStatus.SUCCESS else 'analysis_incomplete')
                evidence['difc']=outcome.record.model_dump(mode='json')
                if response.action in ('ALLOW','MASK'):
                    if approved is None or approved.input.text!=(response.masked_prompt if response.action=='MASK' else prompt):
                        raise ValueError('approved_body_mismatch')
                    if not integration_enabled(self.state) or epoch(self.state)!=generation: raise ValueError('mode_changed')
        except UnverifiedHistory as exc:
            response=DecisionResponse(action='HOLD',reason_code=str(exc))
        except Exception as exc:
            response=DecisionResponse(action='HOLD',reason_code='integration_analysis_timeout' if isinstance(exc,TimeoutError) else 'integration_evidence_unavailable')
        evidence['processing_ms']=round((time.monotonic()-started)*1000)
        if response.action not in ('ALLOW','MASK'): approved=source=None
        result=Review(response,rid,generation,evidence,approved,source)
        self.journal.record(result)
        return result
    def release(self,review):
        if not integration_enabled(self.state) or epoch(self.state)!=review.generation: raise ValueError('mode_changed')
        if review.approved is None or review.source is None: raise ValueError('missing_evidence')
        self.journal.release(review,self.policy_hash)
    def abandon(self,review):
        self.journal.abandon(review.request_id)


def create_bridge(state, app):
    async def analyze(inp):
        from gemini_qwen_analysis import ObservedModelCall
        browser=app.state.browser_analysis
        bridge.model=browser.model
        observed=ObservedModelCall(browser.client,browser.model)
        result,trace=await InformationAnalyzer(observed).analyze_with_trace(inp,capture_raw=False)
        if observed.failure or not observed.responded: raise ValueError('model_not_observed')
        # Fixed diagnostic codes/counts only; never persist model output,
        # excerpts, normalization values or raw input in the browser journal.
        counts={}
        for rejection in trace.rejections:
            key=(rejection.stage,rejection.reason)
            counts[key]=counts.get(key,0)+1
        return result, {'llm_calls':trace.llm_calls,
            'rejections':[{'stage':stage,'reason':reason,'count':count} for (stage,reason),count in sorted(counts.items())],
            'invalid_candidate_count':sum(len(c.invalid_candidates) for c in trace.chunks)}
    from contextlib import asynccontextmanager
    @asynccontextmanager
    async def semantic_client():
        yield app.state.browser_analysis.client
    bridge=TrackBBridge(state,analyze,semantic_client_factory=semantic_client,audit=getattr(app.state,'audit',None))
    return bridge
