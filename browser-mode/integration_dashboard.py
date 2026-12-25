"""Read-only projection of browser decisions into the existing Admin UI.

Potential external exposure is not a verified receiver receipt. No original
restricted text is persisted or fabricated by this projection. Older v040
rows have summary evidence only; newer rows include redacted classification.
"""
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from uuid import NAMESPACE_URL, uuid5

from fastapi.responses import JSONResponse, RedirectResponse
from security_engine.core.models import AnalysisResult
from security_engine.engines.classification import ClassificationPolicy, classify
from security_engine.storage.admin import AuditNotFound
from review_diagnostics import review_codes
from session_guard import read_incidents

ACTIONS = ('ALLOW', 'MASK', 'BLOCK', 'HOLD', 'PENDING')
OUTCOMES = ('UPSTREAM_RESPONDED', 'UPSTREAM_UNCONFIRMED', 'NOT_FORWARDED', 'PENDING', 'BROWSER_ONLY')
SEOUL = timezone(timedelta(hours=9))
POLICY_PATH = Path(__file__).with_name('integration-policy.json')


def _connect(path):
    return sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=3)


def _time(value):
    return datetime.fromisoformat(value).astimezone(UTC)


def _identifier(rid, label):
    return str(uuid5(NAMESPACE_URL, f'n2sf-browser-audit:{rid}:{label}'))


def read_dashboard(state, *, request_id=None, limit=None):
    """Compatibility diagnostic view, also used by the existing UI adapter."""
    path = Path(state) / 'integration.sqlite3'
    if not path.is_file():
        return []
    with closing(_connect(path)) as db:
        sql = 'SELECT id,at,action,reason,details,state FROM decisions'
        params = []
        if request_id is not None:
            sql += ' WHERE id=?'
            params.append(str(request_id))
        sql += ' ORDER BY at DESC,id'
        if limit is not None:
            sql += ' LIMIT ?'
            params.append(limit)
        rows = db.execute(sql, params).fetchall()
    items = [dict(request_id=rid, timestamp=at, action=act, reason_code=reason,
                  analysis=json.loads(details), decision_state=st, network=[])
             for rid, at, act, reason, details, st in rows]
    return attach_network(state, items)


def attach_network(state, items, *, conversation_only=False):
    """Append matching proxy observations to each decision without copying prompt data."""
    index = {item['request_id']: item for item in items}
    log = Path(state) / 'proxy-events.jsonl'
    if index and log.is_file():
        with log.open('rb') as handle:
            for line in handle:
                try:
                    event = json.loads(line)
                    item = index.get(event.get('request_id'))
                    if not item or event.get('action') != item['action'] or event.get('destination') != 'chatgpt.com':
                        continue
                    analysis = item.get('analysis') or {}
                    scoped = analysis.get('thread_id') or isinstance(analysis.get('combination'), dict)
                    if (conversation_only or scoped) and event.get('stage') != 'conversation':
                        continue
                    item['network'].append({k: event[k] for k in ('timestamp','outcome','status') if k in event})
                except (ValueError, TypeError, AttributeError):
                    continue
    return items


def transmission_status(item):
    # A UI decision is not an observed proxy request. A withheld request is
    # explicitly marked as such, and the detail never fabricates a proxy event.
    if item['decision_state'] in ('UI_WITHHELD', 'NOT_RELEASED'):
        return 'NOT_FORWARDED'
    if item['decision_state'] == 'POSSIBLE_EXPOSURE':
        completed = [e for e in item['network'] if e.get('outcome') in
                     ('UPSTREAM_RESPONDED','UPSTREAM_UNCONFIRMED','NOT_FORWARDED')]
        return completed[-1]['outcome'] if completed else 'UPSTREAM_UNCONFIRMED'
    return 'PENDING'


def summary(item):
    a = item['analysis']
    difc = a.get('difc') or {}
    return {
        'request_id': item['request_id'], 'created_at': item['timestamp'],
        'organization_id': 'synthetic-local', 'principal_id': 'Browser Mode',
        'session_id': 'external-demo-possible-exposures',
        'recipient_scope_id': 'chatgpt.com-synthetic-exercise',
        'destination_id': 'chatgpt.com', 'browser_provider': 'chatgpt.com',
        'source': 'browser_combination' if isinstance(a.get('combination'), dict) else 'browser_qwen',
        'action': item['action'], 'reason_code': item['reason_code'],
        'analysis_status': (a.get('original') or {}).get('status'),
        'original_grade': a.get('original_grade'),
        'effective_grade': difc.get('replacement_effective_grade') if item['action']=='MASK' else difc.get('effective_grade'),
        'combination_risk': (a.get('graph') or {}).get('status') == 'block',
        'transmission_status': transmission_status(item),
        'browser_action': None, 'browser_reason': None,
        'browser_observation_id': None, 'decision_request_id': item['request_id'],
    }


def _classification(a, part):
    data = a.get(part) or {}
    if not data:
        return None
    grade = a.get('original_grade' if part == 'original' else 'replacement_grade')
    record = data.get('classification')
    if record:
        return record
    # Legacy rows only retained the grade, status and rule IDs. Do not invent
    # evidence spans, statement IDs, model name or a validated classification.
    return {'analysis_id': data.get('analysis_id'), 'input_id': None,
            'policy_id': a.get('policy'), 'policy_version': '1.0',
            'analysis_status': data.get('status'), 'recommended_grade': grade,
            'review_required': grade is None or data.get('status') != 'success',
            'reason_codes': data.get('rules', []), 'evidence': []}


def _qwen(item, part):
    a = item['analysis']; data = a.get(part) or {}
    if not data:
        return None
    return {'status': 'completed', 'model': a.get('model') or '기록되지 않음',
            'updated_at': item['timestamp'], 'analyzer_version': data.get('analyzer_version'),
            'classification': _classification(a,part), 'predicates': data.get('statement_predicates', {})}


def _approved_analysis(state, item):
    """Only display a genuinely stored approved payload, never restricted originals."""
    if item['decision_state'] != 'POSSIBLE_EXPOSURE' or item['action'] not in ('ALLOW','MASK'):
        return []
    path = Path(state) / 'integration.sqlite3'
    with closing(_connect(path)) as db:
        row = db.execute('SELECT policy_hash,source,analysis FROM possible_exposures WHERE id=?', (item['request_id'],)).fetchone()
    if row is None:
        return []
    try:
        import hashlib
        policy = ClassificationPolicy.model_validate_json(POLICY_PATH.read_bytes())
        if hashlib.sha256(policy.model_dump_json().encode()).hexdigest() != row[0]:
            return []
        analysis = AnalysisResult.model_validate_json(row[2])
        cls = classify(analysis, policy)
        part = 'replacement' if item['action'] == 'MASK' else 'original'
        expected = (item['analysis'].get(part) or {}).get('analysis_id')
        if (str(analysis.input.context.request_id) != item['request_id']
                or str(analysis.metadata.analysis_id) != expected
                or analysis.input.context.organization_id != 'synthetic-local'
                or analysis.input.context.principal_id != 'external-demo-operator'
                or analysis.input.context.destination_id != 'chatgpt.com'
                or analysis.input.context.session_id != 'external-demo-possible-exposures'
                or cls.recommended_grade != 'O' or cls.review_required
                or len(cls.evidence) != 1 or cls.evidence[0].rule_id != row[1]):
            return []
        return [{'analysis_id': expected, 'variant': 'masked' if part=='replacement' else 'original',
                 'text_hash': hashlib.sha256(analysis.input.text.encode()).hexdigest(),
                 'result': analysis.model_dump(mode='json'),
                 'classifications': [cls.model_dump(mode='json')], 'risk_assessments': []}]
    except (ValueError, TypeError, OSError):
        return []


def _audit_part(analysis, part):
    report = analysis.get(part) or {}
    if isinstance(analysis.get('combination'), dict):
        fields = review_codes(report)
        if report.get('status') in ('success', 'partial'):
            fields['status'] = report['status']
        return fields
    return {k:v for k,v in report.items() if k in ('entities','statements','predicates','issues','status','diagnostics')}


def detail(state, item):
    a = item['analysis']; s = summary(item); rid = item['request_id']; difc = a.get('difc') or {}
    decision_id = _identifier(rid, 'decision-view')
    qwen = _qwen(item, 'original') if s['source'] == 'browser_qwen' else None
    graph = a.get('graph') or {}
    if qwen:
        qwen['processing_ms'] = a.get('processing_ms')
        qwen['replacement_analysis'] = _qwen(item, 'replacement')
        if graph:
            qwen['combination_review'] = {'reviewed_original_grade': a.get('original_grade'),
                'effective_grade': difc.get('effective_grade'), 'mask_spans': [],
                'replacement_effective_grade': difc.get('replacement_effective_grade'),
                'risk_analysis_ids': a.get('related_analysis_ids', [])}
    analyses = _approved_analysis(state, item) if s['source'] == 'browser_qwen' else []
    basis = (a.get('replacement') if item['action']=='MASK' else a.get('original')) or {}
    observed = []
    # Only actual final proxy observations become existing UI events. Keep
    # authorization and header-only observations separate in browser_audit.
    for i,event in enumerate(item['network']):
        if event.get('outcome') not in ('UPSTREAM_RESPONDED','UPSTREAM_UNCONFIRMED','NOT_FORWARDED'):
            continue
        observed.append({'event_id': _identifier(rid,f'projection-{i}'), 'attempt_id': _identifier(rid,'attempt-view'),
                         'request_id':rid, 'decision_id':decision_id, 'source':'web_proxy',
                         'observed_at':event['timestamp'], 'outcome':event['outcome'], 'upstream_status':event.get('status'),
                         'verified_delivery':False, 'payload_analysis_id':basis.get('analysis_id') if analyses else None,
                         'payload_text_hash':analyses[0]['text_hash'] if analyses else None, 'actual_recipient_scope_id':None})
    uncertain = item['decision_state']=='POSSIBLE_EXPOSURE' and s['transmission_status']!='NOT_FORWARDED'
    return {'request': {k:s[k] for k in ('request_id','created_at','organization_id','principal_id','session_id','recipient_scope_id','destination_id')},
            'source':s['source'], 'analyses':analyses,
            'decisions':[{'decision_id':decision_id,'analysis_id':basis.get('analysis_id'),
                'action':s['action'],'reason_code':s['reason_code'],'policy_version':a.get('policy'),
                'original_grade':s['original_grade'],'effective_grade':s['effective_grade'],'created_at':s['created_at'],
                'difc':{**difc,'original_analysis_id':(a.get('original') or {}).get('analysis_id'),
                        'replacement_analysis_id':(a.get('replacement') or {}).get('analysis_id')} if difc else None}],
            'server_decision':{'request_id':rid,'source':s['source'],'provider':'chatgpt.com','action':s['action'],
                               'reason_code':s['reason_code'],'policy_id':a.get('policy'),'created_at':s['created_at']},
            'browser_observations':[], 'notice_flow':None, 'qwen_analysis':qwen, 'gemini_analysis':None,
            'transmission_events':observed, 'history_sources':{},
            'exposure':{'confirmed':0,'uncertain':int(uncertain), 'issues':['delivery_unknown'] if uncertain else []},
            'browser_audit':{'decision_state':item['decision_state'],'transmission_status':s['transmission_status'],
                             'network':item['network'],'history_basis':a.get('history_basis'),
                             'prior_possible_exposures':a.get('prior_possible_exposures'),
                             'mask_recovery':a.get('mask_recovery'),
                             'original':_audit_part(a,'original'),
                             'replacement':_audit_part(a,'replacement'),
                             'graph':{k:v for k,v in graph.items() if k in ('status','coverage','rule_predicates','matched_history_count','identity_basis')},
                             'related_analysis_ids':a.get('related_analysis_ids',[]), 'related_requests':a.get('related_requests',[])}}


class BrowserAuditView:
    """Combine existing administrative rows with browser journal, read-only."""
    def __init__(self, store, state):
        self.store, self.state = store, Path(state)

    def _rows(self, q='', day=None):
        browser = [summary(i) for i in read_dashboard(self.state)]
        if day is not None:
            browser = [r for r in browser if _time(r['created_at']).astimezone(SEOUL).date()==day]
        if q:
            needle=q.casefold()
            browser=[r for r in browser if any(needle in str(r.get(k) or '').casefold() for k in ('request_id','principal_id','session_id','destination_id','browser_provider','decision_request_id'))]
        rows={r['request_id']:r for r in self.store.console_rows(day,q)}
        rows.update({r['request_id']:r for r in browser})
        return sorted(rows.values(),key=lambda r:(_time(r['created_at']),r['request_id']),reverse=True)

    def console_rows(self, day=None, q=''):
        return self._rows(q,day)

    def list_requests(self, *, q='', action=None, outcome=None, limit=25, offset=0):
        rows=[r for r in self._rows(q) if (not action or r['action']==action) and (not outcome or r['transmission_status']==outcome)]
        return {'items':rows[offset:offset+limit],'total':len(rows),'limit':limit,'offset':offset}

    def overview(self):
        rows=self._rows(); actions=Counter(r['action'] for r in rows); outcomes=Counter(r['transmission_status'] for r in rows)
        return {'total_requests':len(rows),'decisions':{k:actions[k] for k in ACTIONS},
                'transmissions':{k:outcomes[k] for k in OUTCOMES},
                'analysis_gaps':sum(r.get('analysis_status')!='success' for r in rows), 'recent_activity':rows[:8]}

    def detail(self, request_id):
        items=read_dashboard(self.state,request_id=request_id)
        return detail(self.state,items[0]) if items else self.store.detail(request_id)

    def console_detail(self, request_id):
        items=read_dashboard(self.state,request_id=request_id)
        return detail(self.state,items[0]) if items else self.store.console_detail(request_id)


def install_dashboard(app,state):
    """Legacy diagnostic API remains; old HTML paths redirect to existing UI."""
    if hasattr(app.state,'store'):
        app.state.read_store=BrowserAuditView(app.state.store,state)
    @app.get('/api/protection/alerts')
    def protection_alerts():
        try:
            return JSONResponse(read_incidents(state), headers={'Cache-Control': 'no-store'})
        except (sqlite3.Error, OSError):
            return JSONResponse({'error':'protection_alerts_unavailable'}, status_code=503)
    @app.get('/integration/api', include_in_schema=False)
    def data():
        try: return JSONResponse({'history_basis':'potential_external_exposure_not_verified_receipt','items':read_dashboard(state,limit=100)})
        except (sqlite3.Error, ValueError): return JSONResponse({'error':'audit_unavailable'},status_code=503)
    @app.get('/integration',include_in_schema=False)
    @app.get('/legacy-dashboard',include_in_schema=False)
    def legacy():
        return RedirectResponse('/',status_code=307)
