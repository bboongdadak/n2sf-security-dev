# 관리자 DB와 대시보드

이 로컬 작업본은 `feat/security-engine-core`의 `0788ff3`과 관리용 감사 저장소를 함께 사용한다.
공통 `AnalysisResult` 1.0을 저장하고 팀의 `feat/security-classification` 커밋
`259261d`에 있는 분류기를 호출한다.

## 구현 범위

- 요청, 분석, 분류 결과, 판정, 전송 이벤트를 각각 저장한다. PostgreSQL에서는 분석과 분류 결과를 JSONB로 보존한다.
- 분석·판정·전송 입력 API, 현황·검색·필터·페이지 조회·상세 API, 범위별 노출 이력 조회 API.
- 한국어 React 대시보드: 원본/마스킹본, 개체·주장·원문 근거, 판정과 전송의 차이, JSON 확인.
- 동일 ID 재수신은 멱등 처리하며 내용이 바뀐 동일 ID는 409를 반환한다.
- MASK는 새 입력 ID로 재분석한 마스킹본을 판정 및 실제 전송에 연결한다.
- 차단은 누적 노출에서 제외하고, 전달 불확실 건은 별도로 보존한다.

## 빠른 실행

Python 3.12, uv, Node.js 22.12 이상, pnpm이 필요하다. 저장소 루트에서 실행한다.

```powershell
cd dashboard
pnpm install --frozen-lockfile
pnpm build
cd ../security-engine
uv sync --group dev --python 3.12
uv run python scripts/serve_admin.py --local
```

관리자와 판정 서버는 기본으로 `.runtime/admin-demo.sqlite3`를 공유한다. `http://127.0.0.1:8765`에서 **관리자로 입장**을 선택한다. 콘솔은 한국 시간으로 날짜를 구분하고 초기 시드 12건을 제외한 수집 기록을 자동으로 갱신한다. `--local`은 시드 요청을 생성하지 않는다.

프런트엔드 개발 시 백엔드를 실행한 상태에서 별도 터미널의 `dashboard`에서 `pnpm dev`를 실행한다.
Vite는 `/api`와 `/health`를 8765로 전달한다. 배포 빌드는 FastAPI가 같은 출처로 제공한다.

## 정보 결합 위험 근거

요청 상세에서 원본 또는 마스킹본을 선택하면 그 본문을 평가한 시점의 근거를 볼 수 있다. 어떤 자료를 함께 사용했는지, 어떤 정책 규칙을 적용했는지, 엔진이 어떤 등급을 권고했는지 확인한다. 필수 검사를 마치지 못한 경우에는 평가에 기록된 검사 공백도 확인한다. 전송을 허용·보류·차단한 결과는 같은 요청의 정책 판정에서 확인한다.

과거 요청의 전달 증빙이 현재 분석에 연결되면 분석 탭에서 이전 요청, 이번 요청, 적용된 제한을 세로로 확인한다. 저장된 원문과 근거 범위가 일치하는 구절을 강조하고, 연결된 요청의 상세 기록을 열 수 있다.

평가 생산자는 분석을 등록한 뒤 내부 수집 API로 평가 결과와 원래 송신 후보의 관측 시각을 보낸다. 이전 요청이나 등록 예문만 검사한 브라우저 요청에는 위험 평가가 없을 수 있다. 요청 상세를 연 상태에서 주소를 복사하면 같은 로컬 대시보드의 해당 요청을 다시 열 수 있다. [평가 수집 예제](../../contracts/admin-api.md#입력-계약)

## 브라우저 요청 한 건에서 판정과 처리 확인

확장 0.3.4에서 판정 서버는 응답 전에 자신의 판정을 기록하고, 확장은 같은 판정 요청 ID에 실제 처리 결과를 연결한다. 대시보드의 **요청 기록**에서 한 행을 열면 **서버 판정**과 **크롬 확장 처리**에 각각의 시각과 사유가 나온다. 예를 들어 서버가 마스킹을 승인했어도 사용자가 그사이 초안을 편집하면 확장에는 전송 보류가 표시된다. 한쪽 기록이 늦으면 먼저 도착한 기록부터 볼 수 있다. 이전 버전의 연결 ID 없는 관측은 개별 기록으로 보존한다. [확장 설치와 예문](../../extension/README.md#5-관리자-대시보드와-db-공유)

## DIFC 판정과 관리자 기록 연결

팀 DIFC 커밋 `9de16da`의 `POST /decisions`가 반환하기 전에 판정과 분석 근거를 관리자 DB에 저장한다.
같은 DB를 사용하는 관리자 화면의 **요청 기록 → 요청 상세 → 처리 흐름 → 정책 판정 기록**에서 사유와 본문별 등급을 확인한다.
원본(v1)부터 중간본, 최종 마스킹본(최대 v4)까지 각 링크는 그때 사용한 분석을 연다. 도중에 분석을 얻지 못하면 그 단계에 근거 미연결 상태가 표시된다.
판정 저장만으로 전송이나 수신이 확정되지는 않는다.

1. 위 **빠른 실행** 절차로 관리자 대시보드를 시작한다.
2. 별도 터미널의 `security-engine` 폴더에서 `uv run python scripts/serve_difc_admin.py --demo --port 18002`를 실행한다.
   이 예시는 확장의 예문 판정 서버가 사용하는 18001을 비워 둔다. 두 서버와 대시보드는 기본 데모 DB `.runtime/admin-demo.sqlite3`를 공유한다. 팀 Proxy B와 직접 연결할 때는 DIFC 판정 서버가 18001을 단독으로 사용한다.
3. PowerShell에서 아래 요청을 보내고 대시보드를 새로고침한다. `$id`로 요청을 검색할 수 있다.

```powershell
$id = [guid]::NewGuid().ToString()
$body = @{
    request_id = $id
    destination = 'http://127.0.0.1:18000/chat'
    conversation_id = 'difc-audit-demo'
    prompt = '공유 코드 DEMO-1234'
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:18002/decisions' -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
```

이 예문에서 원본의 합성 분석 등급은 O → S이고, 별도 마스킹본의 등급은 O → O다.
실제 DIFC 정책이 재검사 결과를 받아 `MASK / replacement_approved`와 `공유 코드 [마스킹됨]`을 반환한다.
같은 요청 ID와 내용의 재시도는 동일 판정을 재사용한다. 다른 내용을 시험할 때는 새 요청 ID를 사용한다.
세 단계로 확인하려면 새 요청 ID로 `공유 코드 ALPHA-1111 BETA-2222 GAMMA-3333`를 보낸다. 요청 상세에서 본문 버전 v1~v4를 차례로 열면 코드가 하나씩 가려지고 최종 문장은 `공유 코드 [마스킹됨] [마스킹됨] [마스킹됨]`이다.
공개 예문 `새빛 프로젝트의 공개 일정은 12월 20일입니다.`는 허용, `훈련용 -----BEGIN PRIVATE KEY-----`는 차단,
분석 근거가 없는 문장은 보류가 된다. 이 검증은 로컬에서 판정과 기록까지만 수행한다.

실제 분석 생산자는 `create_audited_difc_app(store, resolve_context=..., analyze=...)`에 검증된 사용자 문맥과
본문별 `(BoundAnalysis, AnalysisIngest)`를 제공한다. 시연용 문맥과 합성 등급은 `--demo`에서만 사용한다.
기존 Alembic 관리 DB에는 서버 시작 전 `uv run alembic upgrade head`를 실행한다. `0006_difc_mask_attempts`는 재시도에 걸쳐 마스킹 횟수를 보존하고, `0007_difc_not_forwarded`는 분석 전 보류·차단의 미전송 관측을 기록한다. `0008_risk_assessments`는 평가 당시의 위험 근거를 해당 분석에 연결한다.

## PostgreSQL

루트 `.env.example`을 참고한다. 앱은 `.env`를 자동으로 읽지 않으므로 셸 환경변수로 설정한다.
비밀번호와 수집 토큰은 서로 다른 무작위 값으로 준비한다. 비밀번호의 URL 특수문자는 인코딩한다.

```powershell
# 저장소 루트. Docker를 사용하는 경우에만 실행한다.
$env:N2SF_POSTGRES_PASSWORD = '<local-database-password>'
docker compose -f compose.admin.yaml up -d

$env:N2SF_ADMIN_DATABASE_URL = 'postgresql+psycopg://n2sf:<url-encoded-password>@127.0.0.1:55432/n2sf_admin'
$env:N2SF_ADMIN_INGEST_TOKEN = '<random-token-at-least-32-characters>'
cd security-engine
uv run alembic upgrade head
uv run python scripts/serve_admin.py
```

데모 없이 실행하면 스키마를 자동 생성하지 않으므로 마이그레이션을 먼저 적용한다.
빈 DB에서는 빈 화면을 표시한다. 의도적으로 합성 자료를 넣으려면 별도 데모 DB에서 `--demo`로 실행한다.
이미 `--demo`로 생성한 SQLite DB는 Alembic 관리 DB가 아니므로 운영용 마이그레이션에는 새 DB를 사용한다.

제공하는 서버는 루프백 전용이다. 조회 API는 로컬 사용자를 신뢰하며 별도 사용자 로그인은 없다.
내부 수집·노출 조회는 `X-Ingest-Token`이 필요하다. Host/Origin을 확인하고 응답 캐시를 끈다.
원문이 DB에 보존되므로 공용 서버 배포 전에는 사용자 인증, 권한, 보존·삭제 정책이 추가로 필요하다.

## 팀 코드 연결 순서

1. 인증·라우팅 경계가 확정한 `ScopeKey`와 분석 결과를 `/internal/analyses`에 보낸다.
2. 서버에서 자동 분류를 사용하려면 해당 기관의 정책 JSON을 설정한다.
   예를 들어 `security-engine`에서 `uv run python scripts/serve_admin.py --classification-policy policies/classification/prototype.json`으로 실행한다.
   환경변수 `N2SF_ADMIN_CLASSIFICATION_POLICY`로도 경로를 지정할 수 있다. 정책에 명시된 기관이
   입력 기관과 다르면 분류기는 검토 필요 결과를 반환한다. 정책을 지정하지 않은 일반 서버는
   외부 분류기가 보낸 결과를 `POST /internal/classifications`에서 수집한다.
3. 정책 엔진이 판정 ID와 사용한 분석 ID를 `/internal/decisions`에 보낸다. 분류기의 권고 등급,
   동적 흐름 통제가 정하는 최종 등급, 실제 전송 상태를 각각 조회할 수 있다.
4. 전송 경계가 `attempt_id`, 실제 본문 분석 ID/해시, 수신 범위와 관측 결과를 보낸다.

현재 Proxy B JSONL에는 이 연결 정보가 없다. `scripts/import_proxy_history.py`는 명시적 bindings
파일이 있는 경우에만 가져온다. 전송 본문을 연결하려면 먼저 분석과 판정을 등록한다. 분석 전 보류·차단도 실제 프록시가 미전송을 관측했다면 해당 요청에 기록된 DIFC 판정 ID로 연결할 수 있다. bindings는 신뢰할 수 있는 연동
코드가 만들며 화면에서 임의의 기관·수신 범위를 입력받아 신뢰하지 않는다.

```json
{
  "<request-uuid>": {
    "attempt_id": "<attempt-uuid>",
    "decision_id": "<registered-decision-uuid>",
    "payload_analysis_id": "<actual-payload-analysis-uuid>",
    "payload_text_hash": "<sha256-hex>",
    "verified_delivery": false
  }
}
```

```powershell
uv run python scripts/import_proxy_history.py <history.jsonl> --bindings <bindings.json>
```

`NOT_FORWARDED`에는 본문 ID·해시를 넣지 않는다. 확인된 전송에는 정확한 본문과 실제 수신 범위를
별도로 확인한 증빙이 필요하다. HTTP 응답만 보고 `verified_delivery=true`로 설정하지 않는다.
현재 import는 파일 단위 트랜잭션이 아니므로 중간 실패 시 앞선 이벤트는 보존되며 재실행으로 복구한다.
이 도구는 과거 JSONL 가져오기이며 자동 실시간 프록시 훅은 후속 작업이다.

`/internal/exposure-state`는 기관·사용자·세션·논리 수신 구획이 모두 정확히 일치하는 범위만 조회한다.
감사 DB 외부의 전송 누락을 입증할 수 없어 항상 `coverage=partial`, `history_unverified`를 반환한다.
이 결과를 완전한 과거 이력이나 송신 승인으로 사용하면 안 된다. 기존 EvidenceStore의 스냅샷·예약·
버전 검증과 연결하는 어댑터는 별도 구현이 필요하다.

## 검증 실행

`security-engine`에서 실행한다. 기본 테스트는 SQLite를 사용하고 PostgreSQL 테스트는 별도
테스트 DB URL이 있을 때 활성화한다. PostgreSQL 테스트는 임시 스키마를 생성·제거하므로 테스트 전용
DB와 해당 권한을 사용한다. Ollama 통합 테스트는 기존 가이드처럼 별도로 활성화한다.

```powershell
uv run pytest -v
uv run ruff check .
uv run ruff format --check .
$env:N2SF_TEST_DATABASE_URL = '<dedicated-postgresql-test-url>'
uv run pytest -v tests/unit/test_admin_audit.py
```

Proxy B 검증은 팀 커밋 `8724b32`에서 가져온 로컬 `proxy/src`의 프록시와 서비스 어댑터를 사용한다.
프록시 의존성은 엔진의 httpx와 버전이 달라 독립 가상환경에 설치한다.

```powershell
uv venv ../.runtime/proxy-venv --python 3.12
uv pip install --python ../.runtime/proxy-venv/Scripts/python.exe mitmproxy==12.3.1 httpx==0.28.1 fastapi==0.165.0 uvicorn==0.55.0 pydantic==2.14.4
uv run python scripts/verify_proxy_admin_integration.py --proxy-python ../.runtime/proxy-venv/Scripts/python.exe
```

이 검증은 18000, 18001, 18080, 18765 포트가 비어 있어야 한다. 허용·마스킹·차단·보류·타임아웃·잘못된
판정·잘못된 마스킹 7건을 실제 HTTP로 전송하고, 수신 본문·API 적재·중복 재수신·마스킹 노출을 확인한다.
분석과 판정의 연결 메타데이터는 합성 fixture가 공급한다. 실제 LLM 판단 정확도를 평가하는 테스트는 아니다.
PostgreSQL URL을 설정하면 같은 검증이 해당 테스트 DB에 합성 기록을 추가한다.
