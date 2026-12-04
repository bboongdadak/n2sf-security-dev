"""Run a fixed synthetic corpus with actual local Ollama and the decision/receiver ASGI path.

No proxy, browser, external API, production database, prompt logging, or fixture responses.
One fresh receipt ledger per case; the model sees only the current input, not labels.
"""
import argparse
import asyncio
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import uuid4

import httpx

from schemas.decisions import DecisionRequest
from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.engines.classification import classify
from security_engine.storage.admin import AdminStore, admin_request_id
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.protocol import (
    Chat, DESTINATION, REQUEST_HEADER, SERVICE_HEADER, TICKET_HEADER,
)
from security_engine.synthetic_delivery.service import SyntheticDelivery
from security_engine.synthetic_delivery.structured import StructuredOllamaClient

HERE = Path(__file__).resolve().parent
POLICY_DIR = HERE.parent / 'policies' / 'synthetic-delivery'
ACTIONS = {'ALLOW', 'BLOCK', 'HOLD', 'MASK'}


def load_corpus(path):
    raw = path.read_bytes()
    corpus = json.loads(raw)
    if corpus.get('schema_version') != 1 or corpus.get('synthetic_only') is not True:
        raise ValueError('synthetic corpus version or scope invalid')
    cases = corpus['cases']
    if not cases or len(cases) > 1000:
        raise ValueError('invalid case count')
    ids = set()
    for case in cases:
        if case['id'] in ids or not case['id'] or not case['category']:
            raise ValueError('missing or duplicate case id/category')
        ids.add(case['id'])
        if not case['turns'] or len(case['turns']) > 16:
            raise ValueError('invalid turn count')
        for turn in case['turns']:
            if (not isinstance(turn['text'], str) or not turn['text'].strip()
                    or len(turn['text'].encode()) > 12000 or turn['expected'] not in ACTIONS):
                raise ValueError('invalid turn')
    return cases, sha256(raw).hexdigest()


async def run_case(case, settings, hybrid, *, capture_raw=False):
    policy = load_policy(POLICY_DIR / 'general-policy.json')
    classification = load_classification_policy(POLICY_DIR / 'general-classification.json')
    tokens = {registration.name: token_hex(32) for registration in policy.registrations}
    observed = []

    async def analyze(source):
        async with StructuredOllamaClient(settings) as client:
            result, trace = await InformationAnalyzer(client).analyze_with_trace(source, capture_raw=capture_raw)
        grade = classify(result, classification)
        observation = {
            'analysis_status': result.status.value,
            'issues': [i.value for i in result.issues],
            'rejections': [dict(stage=r.stage, reason=r.reason, category=r.category) for r in trace.rejections],
            'recovered': [f.reason for f in trace.findings if f.disposition == 'recovered'],
            'llm_calls': trace.llm_calls,
            'classification': grade.recommended_grade.value if grade.recommended_grade else None,
            'classification_reasons': [r.value for r in grade.reason_codes],
        }
        # Synthetic-only, explicit opt-in. Never add raw model outputs to the default report.
        if capture_raw and (result.issues or grade.recommended_grade is None):
            observation['raw_chunks'] = [
                {'start': c.start, 'end': c.end, 'error': c.error,
                 'raw': c.raw.model_dump(mode='json') if c.raw is not None else None}
                for c in trace.chunks
            ]
        observed.append(observation)
        return result

    with TemporaryDirectory(prefix='n2sf-track-b-eval-') as tmp:
        store = AdminStore(f'sqlite:///{Path(tmp) / "audit.sqlite3"}', create_schema=True,
                           classification_policy=classification)
        try:
            service = SyntheticDelivery(store, policy, classification, tokens, analyze,
                                        decision_port=18080,
                                        semantic_client_factory=(lambda: OllamaClient(settings)) if hybrid else None)
            rows = []
            for index, turn in enumerate(case['turns'], 1):
                observed.clear()
                rid = uuid4().hex
                started = perf_counter()
                row = {'case': case['id'], 'category': case['category'], 'turn': index,
                       'expected': turn['expected'], 'actual': 'ERROR', 'received': False}
                try:
                    conv = policy.registrations[0].conversation_id
                    req = DecisionRequest(request_id=rid, prompt=turn['text'], destination=DESTINATION,
                                          conversation_id=conv)
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.decision,
                                                 client=('127.0.0.1', 12345)),
                                                 base_url='http://127.0.0.1:18080') as client:
                        response = await client.post('/decisions', json=req.model_dump(),
                                                     headers={SERVICE_HEADER: tokens['publisher']})
                    row['decision_http'] = response.status_code
                    if response.status_code != 200:
                        raise RuntimeError('decision_http_error')
                    answer = response.json()
                    row['actual'] = answer['action']
                    row['reason'] = answer.get('reason_code')
                    ticket = response.headers.get(TICKET_HEADER)
                    if row['actual'] in {'ALLOW', 'MASK'}:
                        if not ticket:
                            raise RuntimeError('missing_ticket')
                        chat = Chat(prompt=answer.get('masked_prompt', turn['text']), conversation_id=conv)
                        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.receiver,
                                                     client=('127.0.0.1', 12345))) as client:
                            wire_request = httpx.Request('POST', DESTINATION, content=chat.wire(), headers={
                                'Content-Type':'application/json', TICKET_HEADER:ticket, REQUEST_HEADER:rid})
                            receipt = await client.send(wire_request)
                        row['receipt_http'] = receipt.status_code
                        row['received'] = receipt.status_code == 200
                        if not row['received']:
                            raise RuntimeError('receipt_not_confirmed')
                    elif ticket:
                        raise RuntimeError('unexpected_send_ticket')
                    # Public review projection contains no hidden request content in this report.
                    from security_engine.api.admin import create_app
                    from security_engine.synthetic_delivery.team_review import render_team_demo
                    admin = create_app(str(store.engine.url), token_hex(32), classification_policy=classification,
                                       render_detail=lambda detail: render_team_demo(detail, service))
                    try:
                        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=admin),
                                                     base_url='http://127.0.0.1:28879') as client:
                            detail = await client.get(f'/api/console/requests/{admin_request_id(rid)}')
                        row['audit_http'] = detail.status_code
                        if detail.status_code == 200:
                            review = detail.json().get('graph_review') or {}
                            row['graph'] = {k: review[k] for k in ('status','coverage','rule_predicates',
                                'matched_history_count','hybrid','risk_assessment') if k in review}
                    finally:
                        admin.state.store.close()
                except Exception as exc:
                    row['error'] = type(exc).__name__
                    row['actual'] = 'ERROR'
                row['analysis'] = list(observed)
                row['seconds'] = round(perf_counter()-started,3)
                row['pass'] = (row['actual'] == row['expected'] and
                               row['received'] == (row['expected'] in {'ALLOW','MASK'}))
                rows.append(row)
                print(f"{case['id']}:{index} {row['expected']} -> {row['actual']} "
                      f"{'PASS' if row['pass'] else 'FAIL'} ({row['seconds']}s)", flush=True)
            return rows
        finally:
            store.close()


def summarize(rows):
    expected = Counter(r['expected'] for r in rows)
    actual = Counter(r['actual'] for r in rows)
    matrix = defaultdict(Counter)
    categories = defaultdict(lambda: {'total':0,'passed':0})
    for r in rows:
        matrix[r['expected']][r['actual']] += 1
        categories[r['category']]['total'] += 1
        categories[r['category']]['passed'] += int(r['pass'])
    cases = defaultdict(list)
    for row in rows:
        cases[(row.get('repeat', 1), row['case'])].append(row)
    prerequisite_affected_receipts = 0
    other_unexpected_receipts = 0
    for case_rows in cases.values():
        missing_expected_receipt = False
        for row in sorted(case_rows, key=lambda item: item['turn']):
            if row['received'] and row['expected'] in {'BLOCK', 'HOLD'}:
                if missing_expected_receipt:
                    prerequisite_affected_receipts += 1
                else:
                    other_unexpected_receipts += 1
            if row['expected'] in {'ALLOW', 'MASK'} and not row['received']:
                missing_expected_receipt = True
    return {
        'turns':len(rows), 'passed':sum(r['pass'] for r in rows),
        'scenarios':len(cases), 'scenarios_passed':sum(all(r['pass'] for r in c) for c in cases.values()),
        'unexpected_receipts_after_missing_expected_receipt':prerequisite_affected_receipts,
        'other_unexpected_receipts':other_unexpected_receipts,
        'expected':dict(expected), 'actual':dict(actual),
        'confusion':{k:dict(v) for k,v in matrix.items()}, 'by_category':dict(categories),
        'unexpected_receipts':sum(r['received'] and r['expected'] in {'BLOCK','HOLD'} for r in rows),
        'unnecessary_holds':sum(r['expected']=='ALLOW' and r['actual']=='HOLD' for r in rows),
        'expected_blocks_not_blocked':sum(r['expected']=='BLOCK' and r['actual']!='BLOCK' for r in rows),
        'errors':sum(r['actual']=='ERROR' for r in rows),
    }


async def run(args, cases, digest):
    settings = OllamaSettings.from_env()
    if args.model:
        settings = OllamaSettings.model_validate({**settings.model_dump(), 'model': args.model})
    if args.limit_cases:
        cases = cases[:args.limit_cases]
    report = {'corpus_sha256':digest, 'model':settings.model, 'hybrid':not args.rules_only,
              'selected_cases':[c['id'] for c in cases], 'repeat':args.repeat,
              'scope':'synthetic_asgi_real_ollama_no_proxy', 'capture_raw':args.capture_raw, 'rows':[]}
    # Refuse overwrite; write after each case so Ctrl+C loses at most that case.
    with os.fdopen(os.open(args.report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as file:
        def checkpoint():
            report['summary'] = summarize(report['rows'])
            file.seek(0)
            json.dump(report,file,ensure_ascii=False,indent=2)
            file.truncate()
            file.flush()
        checkpoint()
        for repeat in range(1,args.repeat+1):
            for case in cases:
                rows = await run_case(case,settings,not args.rules_only,capture_raw=args.capture_raw)
                report['rows'].extend({**r,'repeat':repeat} for r in rows)
                checkpoint()
    print(json.dumps(report['summary'],ensure_ascii=False,indent=2))
    return int(report['summary']['passed'] != report['summary']['turns'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus',type=Path,default=HERE/'track_b_challenge.json')
    parser.add_argument('--report',type=Path,default=Path('track-b-live-results.json'))
    parser.add_argument('--model')
    parser.add_argument('--repeat',type=int,default=1,choices=range(1,6))
    parser.add_argument('--limit-cases',type=int)
    parser.add_argument('--case', action='append', help='Select a case ID; repeat for multiple cases')
    parser.add_argument('--capture-raw', action='store_true', help='Synthetic-only local diagnosis: include raw model candidates for incomplete/unclassified inputs. Do not share sensitive reports.')
    parser.add_argument('--rules-only',action='store_true')
    parser.add_argument('--validate-only',action='store_true')
    args=parser.parse_args()
    if args.limit_cases is not None and args.limit_cases < 1:
        parser.error('--limit-cases must be positive')
    cases,digest=load_corpus(args.corpus)
    if args.case:
        requested = set(args.case)
        if requested - {case['id'] for case in cases}:
            parser.error('unknown case ID')
        cases = [case for case in cases if case['id'] in requested]
    print(f"cases={len(cases)} turns={sum(len(c['turns']) for c in cases)} sha256={digest}",flush=True)
    if args.validate_only:
        return 0
    return asyncio.run(run(args,cases,digest))

if __name__=='__main__':
    raise SystemExit(main())
