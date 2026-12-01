# 관리자 DB와 대시보드

이 구현은 `feat/security-engine-core`의 `2c4c5f9`에 관리용 감사 저장소를 추가한다.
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
uv run python scripts/serve_admin.py --demo
```

`http://127.0.0.1:8765`에서 화면을 연다. 데모 DB는 `.runtime/admin-demo.sqlite3`에 저장한다.
데모 분류 정책은 `policies/classification/admin-demo.json`이다. 합성 요청 10건의 원본 및
마스킹 분석을 입력으로 실제 분류기가 권고 등급을 계산한다. 최신 마스킹 사례에서 원본은 훈련용
키 헤더 표식에 매칭되어 C, 마스킹본은 규칙 미매칭으로 권고 등급 미정·검토 필요가 된다.
예산 사례는 S, 공개 승인 문장과 정확히 일치하는 일정 사례는 O다. 기존 8건짜리 데모 DB에서도
같은 명령으로 분류 이력을 추가할 수 있다.

프런트엔드 개발 시 백엔드를 실행한 상태에서 별도 터미널의 `dashboard`에서 `pnpm dev`를 실행한다.
Vite는 `/api`와 `/health`를 8765로 전달한다. 배포 빌드는 FastAPI가 같은 출처로 제공한다.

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
파일이 있는 경우에만 가져온다. 먼저 분석과 판정을 등록해야 한다. bindings는 신뢰할 수 있는 연동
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

Proxy B 검증은 고정 Git 커밋 `bb9a48e48a06edacf7606a2f945e3c3553ddec0f`의 원본 코드를 임시
디렉터리로 읽어 실행한다. 이 커밋이 없으면 먼저 `git fetch origin feat/interception-b`를 실행한다.
프록시 의존성은 엔진의 httpx와 버전이 달라 독립 가상환경에 설치한다.

```powershell
uv venv ../.runtime/proxy-venv --python 3.12
uv pip install --python ../.runtime/proxy-venv/Scripts/python.exe mitmproxy==12.3.1 httpx==0.28.1 fastapi==0.165.0 uvicorn==0.55.0 pydantic==2.14.4
uv run python scripts/verify_proxy_admin_integration.py --proxy-python ../.runtime/proxy-venv/Scripts/python.exe
```

이 검증은 18000, 18001, 18080, 18765 포트가 비어 있어야 한다. 허용·마스킹·차단·타임아웃·잘못된
판정·잘못된 마스킹 6건을 실제 HTTP로 전송하고, 수신 본문·API 적재·중복 재수신·마스킹 노출을 확인한다.
분석과 판정의 연결 메타데이터는 합성 fixture가 공급한다. 실제 LLM 판단 정확도를 평가하는 테스트는 아니다.
PostgreSQL URL을 설정하면 같은 검증이 해당 테스트 DB에 합성 기록을 추가한다.
