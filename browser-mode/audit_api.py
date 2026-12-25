"""Browser Mode's local administrator console. No public data or demo sign-in."""
import asyncio
import secrets
import sqlite3
import time
from collections import Counter, deque
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID

from cryptography.fernet import InvalidToken
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from audit_store import AuditStore, utc
from integration_dashboard import ACTIONS, SEOUL, read_dashboard, summary
from review_diagnostics import review_details
from security_engine.engines.combination.policy import CAT
from session_guard import read_incidents, read_pauses

ASSETS = Path(__file__).resolve().parents[1] / 'dashboard' / 'console'
COOKIE = 'n2sf_console'
PREFIX = '/api/console'
LIFETIME = 30 * 60
GENERAL_CATEGORIES = {c['category']: c['name_ko'].replace('\u00b7', ', ') for c in CAT['general_categories']}
# Display labels for archived university v0.4 decisions, independent of the running engine.
ARCHIVED_ASSETS = {
    "SCH-01": "주민등록번호", "SCH-02": "은행 계좌번호",
    "SCH-03": "장애 및 질병 관련 정보", "SCH-04": "소득 및 재산 정보",
    "SCH-05": "기초생활수급자 증명서", "SCH-06": "가족관계증명서",
    "SCH-07": "학자금 대출 내역", "SCH-08": "북한이탈주민 장학생 정보",
    "SCH-09": "장학금 지급 대상자 전체 명부", "SCH-10": "학생 성명",
    "SCH-11": "학번", "SCH-12": "학과 및 학년",
    "SCH-13": "생년월일", "SCH-14": "휴대전화 번호",
    "SCH-15": "이메일 주소", "SCH-16": "거주지 주소",
    "SCH-17": "학업 성적 및 평점", "SCH-18": "재학/휴학 등 학적정보",
    "SCH-19": "개인별 장학금 수혜 내역", "SCH-20": "장학금 신청서",
    "SCH-21": "장학위원회 심사자료", "SCH-22": "국가근로장학생 근무 내역",
    "SCH-23": "장학금 신청 공지사항", "SCH-24": "장학금 신청 기간",
    "SCH-25": "장학금 선발 기준", "SCH-26": "장학금 종류 및 제도 안내",
    "SCH-27": "장학복지팀 대표 연락처", "SCH-28": "개인 식별 불가능한 장학금 통계",
    "SCH-29": "장학금 신청서 빈 양식", "SCH-30": "학자금 대출 제도 안내",
    "ACA-01": "학생 출결 기록", "ACA-02": "시험/과제 제출 기록",
    "ACA-03": "미공개 시험문제 및 정답", "ACA-04": "공개 학사 일정 및 강의 시간표",
    "ACA-05": "학생 상담/지도 기록", "ACA-06": "공개 승인된 학업 성적 집계 통계",
    "ADM-01": "지원자 인적 및 지원 서류", "ADM-02": "미공개 입학 평가 및 선발 결과",
    "ADM-03": "공개 입학 모집요강", "ADM-04": "개인별 입학 전형 결과",
    "ADM-05": "수험번호", "HR-01": "교직원 개인 급여 정보",
    "HR-02": "교직원 평가/징계 기록", "HR-03": "공개 교직원 채용 공고",
    "FIN-01": "미공개 예산 편성/집행 내역", "FIN-02": "개인 등록금/납부 및 환불 내역",
    "FIN-03": "공개 예산/결산 공시자료", "RES-01": "미공개 연구자료 및 실험 기록",
    "RES-02": "식별 가능한 연구 참여자 정보", "RES-03": "공개 연구성과/논문",
    "IT-01": "개인키/비밀키 자료", "IT-02": "Bearer 토큰 등 인증정보",
    "IT-03": "비공개 시스템 구성 및 취약점 정보", "IT-04": "개인별 접속 및 보안 감사 기록",
    "IT-05": "공식 기밀 지정 업무자료", "LIFE-01": "개인별 기숙사 배정 및 생활기록",
    "LIFE-02": "개인별 도서 대출 기록", "LIFE-03": "공개 시설/행사 이용 안내",
}


class Login(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class Access(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    reason: str = Field(min_length=2, max_length=200)


class ReviewDecision(Access):
    decision: Literal['APPROVE', 'REJECT']


def records(store, state, rid=None):
    # A submission may have stopped before analysis. Do not invent scores or delivery.
    reviews = store.reviews(rid)
    rows = {r['request_id']: r for r in store.rows(rid)}
    for row in rows.values():
        row['review'] = reviews.get(row['request_id'])
        row.update(original_available=True, destination_id='chatgpt.com', original_grade=None,
                   effective_grade=None, graph_status=None, transmission_status='NOT_FORWARDED'
                   if row['action'] in ('HOLD', 'BLOCK') else 'PENDING')
    for item in read_dashboard(state, request_id=rid):
        data = summary(item)
        req = item['request_id']
        a = item['analysis']
        row = rows.setdefault(req, dict(received_at=item['timestamp'], decided_at=item['timestamp'],
            device_id=None, assignee='등록 전', department=None, principal_id=None, attachment_count=None,
            action=item['action'], reason_code=item['reason_code'], request_id=req, original_available=False, review=None))
        for key in ('destination_id', 'original_grade', 'effective_grade', 'analysis_status', 'transmission_status'):
            row[key] = data[key]
        if row['action'] in ('BLOCK', 'HOLD') or (row['review'] and item['decision_state']=='AWAITING_RELEASE'):
            row['transmission_status'] = 'NOT_FORWARDED'
        row['graph_status'] = (a.get('graph') or {}).get('status')
        combination = a.get('combination')
        original = a.get('original') or {}
        category = original.get('general_category')
        if row['original_grade'] is None and isinstance(category, str) and category in GENERAL_CATEGORIES:
            row['general_category'] = category
            if rid:
                row['general_name'] = GENERAL_CATEGORIES[category]
        if isinstance(combination, dict) and not row['graph_status']:
            # The first question may use the paid classifier without inspecting any prior delivery.
            if combination.get('history_count') == 0 and not combination.get('checked') and row['reason_code'] in (
                'analysis_unresolved', 'classification_unresolved', 'public_proof_required'
            ):
                combination = {**combination, 'review_needed': False}
            elif combination.get('checked') is True:
                if row['reason_code'] == 'combination_grade_restricted':
                    row['graph_status'] = 'block'
                elif row['action'] in ('ALLOW','MASK') and not combination.get('review_needed'):
                    row['graph_status'] = 'clear'
                else:
                    row['graph_status'] = 'hold'
            elif combination.get('review_needed') is True:
                row['review_incomplete'] = True
        rules = original.get('rules', [])
        if isinstance(combination, dict):
            rules = [
                k for k in rules if isinstance(k, str) and (k in ARCHIVED_ASSETS or k in ('ip-address', 'budget'))
            ] if isinstance(rules, list) else []
        row['rule_ids'] = rules
        row['policy_id'] = (a.get('difc') or {}).get('policy_id') or a.get('policy')
        row['related'] = [x['request_id'] for x in a.get('related_requests', [])]
        if row['review'] and rid:
            row['related'] = list(dict.fromkeys(row['related'] + a.get('review_history', [])))
        row['analysis_id'] = original.get('analysis_id')
        row['replacement_grade'] = a.get('replacement_grade')
        if rid:
            row['diagnostics'] = []
            row['model'] = a.get('model')
            if isinstance(combination, dict):
                # The original text and reviewer quotations do not belong in the detail response.
                row['engine'] = a.get('engine') or original.get('analyzer_version')
                row['combination'] = {k: combination[k] for k, kind in (
                    ('checked', bool), ('review_needed', bool), ('history_count', int), ('calls', int)
                ) if type(combination.get(k)) is kind}
                assets = combination.get('assets')
                row['combination']['assets'] = [
                    asset for asset in assets if isinstance(asset, str) and asset in ARCHIVED_ASSETS
                ] if isinstance(assets, list) else []
                row['asset_names'] = {k: ARCHIVED_ASSETS[k] for k in rules + row['combination']['assets']
                                      if k in ARCHIVED_ASSETS}
                if row['action'] == 'HOLD' or row.get('review'):
                    row['diagnostics'] = list(review_details(a))
            else:
                row['graph_rules'] = (a.get('graph') or {}).get('rule_predicates', [])
                for part in ('original', 'replacement'):
                    review = a.get(part) or {}
                    for entry in (review.get('diagnostics') or {}).get('rejections', []):
                        row['diagnostics'].append({'part':part, 'stage':entry.get('stage'),
                            'reason':entry.get('reason'), 'count':entry.get('count')})
        row['processing_ms'] = a.get('processing_ms')
        events = [e for e in item['network'] if e.get('outcome') in
                  ('UPSTREAM_RESPONDED', 'UPSTREAM_UNCONFIRMED', 'NOT_FORWARDED')]
        if events:
            row['network_at'] = events[-1].get('timestamp')
            row['http_status'] = events[-1].get('status')
    return sorted(rows.values(), key=lambda r: datetime.fromisoformat(r['received_at']), reverse=True)


def hourly_activity(rows, day, now):
    hour = timedelta(hours=1)
    if day:
        start = datetime.combine(day, datetime.min.time(), tzinfo=SEOUL)
    else:
        local_now = datetime.fromisoformat(now).astimezone(SEOUL)
        start = local_now.replace(minute=0, second=0, microsecond=0) - 23 * hour
    hours = [{'total': 0, 'blocked': 0, 'held': 0} for _ in range(24)]
    for row in rows:
        index = (datetime.fromisoformat(row['received_at']) - start) // hour
        if 0 <= index < len(hours):
            hours[index]['total'] += 1
            if row['action'] == 'BLOCK':
                hours[index]['blocked'] += 1
            # Keep the original hold visible after an operator has resolved it.
            if row['action'] == 'HOLD' or row.get('review'):
                hours[index]['held'] += 1
    return {'start': start.isoformat(), 'hours': hours}


def create_console(state):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    store = AuditStore(state)
    sessions = {}
    failures = deque()
    login_lock = asyncio.Lock()

    def error(status, reason):
        return JSONResponse({'error': reason}, status_code=status, headers={'Cache-Control': 'no-store'})

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(InvalidToken)
    async def storage_unavailable(request, exc):
        return error(503, 'storage_unavailable')

    # Validation errors must not echo passwords or evidence in the response.
    from fastapi.exceptions import RequestValidationError

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return error(400, 'invalid_request')

    @app.middleware('http')
    async def authorize(request: Request, call_next):
        host = request.headers.get('host', '')
        if host not in ('127.0.0.1:28883', 'localhost:28883'):
            return error(403, 'local_only')
        path = request.url.path
        origin = request.headers.get('origin')
        if origin is not None and origin != 'http://' + host:
            return error(403, 'invalid_origin')
        if request.headers.get('sec-fetch-site') in ('cross-site', 'same-site'):
            return error(403, 'invalid_origin')
        if request.method not in ('GET', 'HEAD'):
            if origin != 'http://' + host:
                return error(403, 'invalid_origin')
            if request.method == 'POST':
                length = request.headers.get('content-length', '')
                if not length.isdecimal() or len(length) > 5 or int(length) > 4096:
                    return error(413, 'invalid_size')
                if request.headers.get('content-type', '').split(';')[0] != 'application/json':
                    return error(415, 'expected_json')
        public = path in ('/', '/console.css', '/console.js', '/health', '/assets/aegis.png',
                          '/PretendardVariable.woff2', '/Pretendard-LICENSE.txt') or (
            path == PREFIX + '/session' and request.method == 'POST')
        if not public:
            token = request.cookies.get(COOKIE, '')
            session = sessions.get(token)
            account = store.account() if session else None
            if (not account or session['expires'] <= time.monotonic()
                    or session['auth'][0] != account['revision']):
                sessions.pop(token, None)
                return error(401, 'login_required')
            request.state.actor = account['username']
            request.state.auth = session['auth']
            request.state.viewed = session['viewed']
        result = await call_next(request)
        result.headers.update({
            'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
                                       "base-uri 'none'; object-src 'none'; img-src 'self' data:"
        })
        return result

    @app.get('/')
    def root():
        return FileResponse(ASSETS / 'index.html')

    @app.get('/console.css')
    def style():
        return FileResponse(ASSETS / 'console.css')

    @app.get('/console.js')
    def script():
        return FileResponse(ASSETS / 'console.js', media_type='text/javascript')

    @app.get('/assets/aegis.png')
    def logo():
        return FileResponse(ASSETS.parent / 'dist' / 'assets' / 'aegis.png', media_type='image/png')

    @app.get('/PretendardVariable.woff2')
    def font():
        return FileResponse(ASSETS / 'PretendardVariable.woff2', media_type='font/woff2')

    @app.get('/Pretendard-LICENSE.txt')
    def font_license():
        return FileResponse(ASSETS / 'Pretendard-LICENSE.txt', media_type='text/plain')

    @app.get('/health')
    def health():
        return {'status': 'ready'}

    @app.post(PREFIX + '/session')
    async def login(credentials: Login, request: Request):
        async with login_lock:
            now = time.monotonic()
            while failures and failures[0] < now - 60:
                failures.popleft()
            if len(failures) >= 5:
                return error(429, 'rate_limited')
            if not store.account():
                return error(403, 'setup_required')
            auth = await asyncio.to_thread(store.authenticate, credentials.username, credentials.password)
            if not auth:
                failures.append(now)
                return error(401, 'invalid_credentials')
            failures.clear()
            sessions.pop(request.cookies.get(COOKIE), None)
            for old in list(sessions):
                if sessions[old]['expires'] <= now:
                    del sessions[old]
            while len(sessions) >= 8:
                del sessions[next(iter(sessions))]
            key = secrets.token_urlsafe(32)
            sessions[key] = {'expires': now + LIFETIME, 'auth': auth, 'viewed': set()}
            asyncio.get_running_loop().call_later(LIFETIME, sessions.pop, key, None)
        result = JSONResponse({'username': credentials.username})
        result.set_cookie(COOKIE, key, max_age=LIFETIME, path=PREFIX, httponly=True, samesite='strict')
        return result

    @app.get(PREFIX + '/session')
    def session(request: Request):
        return {'username': request.state.actor}

    @app.get(PREFIX + '/protection')
    def protection():
        return {**read_incidents(state), 'pauses': read_pauses(state)}

    @app.delete(PREFIX + '/session')
    async def logout(request: Request):
        sessions.pop(request.cookies.get(COOKIE), None)
        with store.db() as db:
            store.event(db, request.state.actor, 'logout')
        result = JSONResponse({'closed': True})
        result.delete_cookie(COOKIE, path=PREFIX, httponly=True, samesite='strict')
        return result

    @app.get(PREFIX + '/requests')
    def listing(view: str = Query('overview', pattern='^(overview|requests|grades|graph|events|reviews)$'),
                q: str = Query('', max_length=128), day: date | None = None,
                action: str = '', grade: str = '', files: bool = False,
                offset: int = Query(0, ge=0), limit: int = Query(10, ge=1, le=100)):
        all_rows = records(store, state)
        def waiting(row):
            return (row['review'] or {}).get('status') == 'WAITING'
        def matches(row):
            if view == 'reviews' and not waiting(row):
                return False
            if view == 'events' and row['action'] not in ('MASK','BLOCK','HOLD') and not row['review']:
                return False
            if view == 'graph' and not row.get('graph_status') and not row.get('review_incomplete'):
                return False
            if view == 'grades' and not row.get('analysis_id') and not row.get('original_grade'):
                return False
            if day and datetime.fromisoformat(row['received_at']).astimezone(SEOUL).date() != day:
                return False
            category = 'GENERAL' if row.get('general_category') else row.get('original_grade') or 'UNKNOWN'
            if grade and category != grade:
                return False
            if files and not row.get('attachment_count'):
                return False
            return not q or any(q.casefold() in str(row.get(k) or '').casefold() for k in
                                ('device_id','assignee','principal_id','department','request_id','reason_code','analysis_id'))
        visible = [row for row in all_rows if matches(row)]
        counts = Counter(r['action'] for r in visible)
        filtered = [r for r in visible if not action or r['action']==action]
        result = {'items': filtered[offset:offset + limit], 'total': len(filtered), 'count':len(visible),
                  'review_count': sum(map(waiting, all_rows)),
                  'counts': {k:counts[k] for k in ACTIONS}, 'now': utc()}
        if view == 'overview':
            result['activity'] = hourly_activity(filtered, day, result['now'])
        return result

    @app.get(PREFIX + '/requests/{rid}')
    def get_record(rid: UUID):
        items = records(store, state, str(rid))
        if not items:
            raise HTTPException(status_code=404)
        with store.db() as db:
            items[0]['response_available'] = db.execute(
                'SELECT 1 FROM responses WHERE request_id=?', (str(rid),)).fetchone() is not None
            for key, event in (('views', 'read_original'), ('response_views', 'read_response')):
                items[0][key] = [dict(x) for x in db.execute(
                    'SELECT at,actor,reason FROM admin_events WHERE event=? AND request_id=? ORDER BY id DESC LIMIT 10',
                    (event, str(rid)))]
        return items[0]

    def reveal(rid, access, request, *, response):
        waiting = not response and (store.reviews(str(rid)).get(str(rid)) or {}).get('status') == 'WAITING'
        try:
            data = store.reveal(str(rid), request.state.actor, access.reason, request.state.auth, response=response)
        except PermissionError:
            return error(401, 'login_required')
        except (ValueError, InvalidToken):
            return error(503, 'evidence_unavailable')
        if not data:
            return error(404, 'not_recorded')
        if waiting:
            request.state.viewed.add(str(rid))
        return data

    @app.post(PREFIX + '/requests/{rid}/original')
    def original(rid: UUID, access: Access, request: Request):
        return reveal(rid, access, request, response=False)

    @app.post(PREFIX + '/requests/{rid}/response')
    def response(rid: UUID, access: Access, request: Request):
        return reveal(rid, access, request, response=True)

    @app.post(PREFIX + '/requests/{rid}/review')
    def review(rid: UUID, body: ReviewDecision, request: Request):
        key = str(rid)
        if (store.reviews(key).get(key) or {}).get('status') != 'WAITING':
            return error(409, 'review_closed')
        if key not in request.state.viewed:
            return error(403, 'original_required')
        try:
            changed = store.decide_review(key, request.state.actor, request.state.auth[0],
                                          body.decision, body.reason)
        except PermissionError:
            return error(401, 'login_required')
        request.state.viewed.discard(key)
        if not changed:
            return error(409, 'review_closed')
        return {'review': store.reviews(key)[key]}

    return app
