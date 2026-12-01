# Administrative audit API v0.1

기존 `AnalysisResult` 1.0을 보존하는 관리·연동용 API다. Python 계약은
`security-engine/src/security_engine/api/admin_models.py`에 있다.

| Method | Path | 역할 |
|---|---|---|
| GET | `/health` | DB 연결 상태, 데모 모드 |
| GET | `/api/overview` | 요청 수, 판정·전송 분포, 불완전 분석, 최근 활동 |
| GET | `/api/requests` | `q`, `action`, `outcome`, `limit`(1–100), `offset` |
| GET | `/api/requests/{request_id}` | 요청 문맥, 분석 목록, 판정 목록, 전송 이벤트, 노출 요약 |
| GET | `/api/console/requests` | 초기 시드를 제외한 수집 요청 요약. `day`는 한국 시간 기준 YYYY-MM-DD, `q`는 요청 검색이며 둘 다 생략 가능 |
| GET | `/api/console/requests/{request_id}` | 서버 판정과 확장 처리를 연결한 요청 상세와, 같은 수신 범위에서 검증된 과거 전달 근거 |
| POST | `/api/browser-link` | 루프백 대시보드의 동일 출처에서 현재 Chrome 확장 ID 전용 판정 쓰기 권한 발급 |
| POST | `/api/browser-observations` | 연결된 확장의 처리 결과 수집. 같은 관측 ID의 동일 재전송은 200 |
| POST | `/internal/analyses` | 검증된 범위와 원본/마스킹 분석 |
| POST | `/internal/classifications` | 등록된 분석에 해당하는 팀 분류기의 ClassificationResult |
| POST | `/internal/risk-assessments` | 등록된 본문과 분석에 대해 팀의 정보 결합 위험 평가 결과 수집 |
| POST | `/internal/decisions` | 판정과 근거 분석 연결 |
| POST | `/internal/transmission-events` | 송신 시도와 관측 이벤트 |
| GET | `/internal/exposure-state` | 정확히 일치하는 범위의 confirmed/uncertain 이력 |

`/internal/*`에는 `X-Ingest-Token`이 필요하다. POST 성공은 신규 201, 동일 재수신 200이다.

별도 DIFC 서비스의 `POST /decisions`는 팀 API의 응답 형식을 유지한다. 관리자 DB에 판정과
근거를 저장한 후 응답하며 DB 저장에 실패하면 503을 반환한다. 이 경로는 프록시에 전송 결과를 보고하지 않는다.
관리자 조회에서 `source="difc"`인 요청의 `decisions[].difc`는 정책 ID, 원본·대체본 버전과
각 본문의 원래 등급·유효 등급, `original_analysis_id`와 `replacement_analysis_id`를 담는다.
`decisions[].difc.body_versions`는 실제 검사 단계 순서로 `body_version`, `analysis_id`, `original_grade`, `effective_grade`를 반환한다. 원본은 v1이고 세 차례 치환한 본문은 v4다. 근거를 확보하지 못한 단계는 등급 또는 분석 ID가 null일 수 있다. 과거 판정에는 당시 저장한 단계만 반환한다.
`decisions[].analysis_id`는 최종 판단에 참조된 분석 ID이며 검증된 분석이 없으면 null이다.
판정과 수신 증빙은 독립적으로 조회한다. [연동 예제](../docs/security-engine/admin-dashboard.md#difc-판정과-관리자-기록-연결)

확장이 보내는 `request_id`는 재전송에도 유지하는 확장 관측 ID다. `decision_request_id`는 확장이 판정 서버에 보낸 별도의 UUID이고 서버에 요청하기 전에 중단된 경우 생략한다. 나머지 필드는 `observed_at`, 허용 목록의 `provider`와 `reason`이다. 관리 서버는 관측 사유를 확장 처리 결과로 변환한다. 확장 쓰기 권한은 발급받은 확장 Origin에 결속된다.

서버와 확장의 판정 요청 ID와 서비스가 일치하면 목록에 한 건으로 표시한다. 상세의 `server_decision`은 서버가 저장한 판정이고 `browser_observations`는 확장이 보고한 처리 결과다. 예를 들어 `fixture` 서버가 `MASK`를 기록한 후 확장이 `draft_changed`를 보고하면 확장 처리는 `HOLD`가 된다. 어느 쪽이 먼저 도착해도 결합할 수 있다. 상세에서 서버 증거가 없으면 `server_decision=null`, 확장 증거가 없으면 `browser_observations=[]`다. 기존의 연결되지 않은 확장 기록도 조회할 수 있다. `BROWSER_ONLY`는 외부 수신 여부가 확인되지 않은 확장 관측을 뜻한다.
같은 ID의 내용 변경·잘못된 참조는 409, 없는 조회 대상은 404, 유효하지 않은 형식은 422다.
요청 본문은 2 MiB까지 허용하며 검증 오류 응답에 원문을 돌려주지 않는다.

## 입력 계약

### AI 채팅 전송 판정

ChatGPT, Claude, Gemini의 요청을 같은 정책으로 평가한다. `server_decision.provider`는 실제 사이트 호스트다. 과거 Gemini 판정 출처 `gemini_qwen`과 기존 Gemini 조회 필드 `gemini_analysis`도 읽을 수 있다. 신규 클라이언트는 세 서비스 모두 `qwen_analysis`를 사용한다.

측정값이 있는 새 요청의 `qwen_analysis.processing_ms`는 서버가 원문 분석을 시작해 최종 전송 판정을 내릴 때까지의 밀리초다. 마스킹본을 재검사했으면 그 시간도 포함한다. 모델 적재 중이거나 다른 요청이 모델을 사용 중이면 서버는 이번 요청을 보류하고 모델 입력을 대기열에 넣지 않는다. 이때와 이전 기록에는 측정값이 없을 수 있다.

세 사이트의 공통 서버는 `POST /decisions`에서 실제 Qwen 분석, 팀 분류와 전송 판정을 마친 뒤 응답한다. `GET /api/requests/{request_id}`의 `server_decision.source=browser_qwen`과 `qwen_analysis`에 판정과 근거를 같은 트랜잭션으로 기록한다. `browser_observations`는 확장이 보고한 처리다. 이전 `fixture` 출처의 Qwen 분석은 전송 판정 후 비동기로 수행한 기록이다.

`qwen_analysis.classification`은 원문 권고 등급과 근거다. 검증된 결합 평가가 있으면 `combination_review`에 본문별 유효 등급, 연결된 분석 ID와 원문 마스킹 구간을 저장한다. 재검사한 본문은 `replacement_analysis`에서 확인한다. 구간은 유니코드 코드 포인트 기준의 반개방 범위 `[start, end)`이다. 원문·마스킹본·모델 응답 텍스트는 저장하지 않는다. 과거 ALLOW/MASK에 같은 요청 ID를 다시 사용하면 새로 보내기를 요청해야 한다. 기존 관리 DB에는 `uv run alembic upgrade head`로 `0009_gemini_analyses`를 적용한다.

**팀 판정 증빙 연결.** 서버 환경의 `N2SF_BROWSER_COMBINATION_PROVIDER`에 설치된 파이썬 모듈의 비동기 함수를 `모듈:함수` 형식으로 지정한다. 이 함수는 다음 계약으로 같은 프로세스에서 호출된다.

```python
async def review(request: DecisionRequest, body_version: int,
                 analysis: AnalysisResult, classification: ClassificationResult
                 ) -> tuple[RequestContext, BoundAnalysis] | None: ...
```

기존 `N2SF_GEMINI_COMBINATION_PROVIDER`만 설정한 설치는 그 공급자를 Gemini 요청에만 사용한다. 세 서비스를 연결할 때는 `N2SF_BROWSER_COMBINATION_PROVIDER`를 설정하고 공급자가 실제 목적지별 권한과 분석 근거를 반환하도록 한다.

공급자는 실제 사용자·세션·대화·수신 범위를 확인하고 `external_llm.send` 권한과 **해당 본문**에 대해 평가한 `BoundAnalysis`를 반환한다. 증빙을 확보하지 못하면 `None`을 반환한다. 요청의 선택적 `conversation_id`는 대화 조회용 힌트다. 평가 결과의 `request_id`, `principal_id`, `session_id`, `destination_id`(실제 요청의 `gemini.google.com`, `claude.ai` 또는 `chatgpt.com`), `direction=input`, 분석 ID, 버전, 본문, 분석 상태가 실제 검사와 일치해야 한다. 팀 기본 분류 정책은 원문 O일 때 명시적 공개 승인을 요구한다. 전송은 유효 등급과 권한까지 확인해야 한다.

| 확인된 상태 | 세 서비스의 처리 |
|---|---|
| 원문 S 또는 C | 원문 차단 |
| 원문 O, 권한 확인, 결합 후 O | 원문 허용 |
| 원문 O, 결합 후 C | 차단 |
| 원문 O, 결합 후 S | 검증된 표적을 팀 `mask_prompt`로 치환한다. 2차 본문을 Qwen으로 다시 분석하고 같은 권한 범위에서 원본 등급 O·결합 후 O가 확인되면 대체문만 전송한다. |
| 권한 미수신, 결합 증빙 누락, 등급 미결정, 재검사 불충분 | 보류 |
| 권한 명시적 거부 | 차단 |

현재 공통 브라우저 어댑터는 한 번의 치환을 검증한다. 대체문이 계속 결합 후 S이면 보류한다. 원본 또는 대체문에 대한 확정 제한 등급은 차단한다. 모델·감사 저장 실패 시에는 전송을 승인하지 않는다.

`AnalysisIngest`:

```text
scope: {organization_id, principal_id, session_id, recipient_scope_id}
variant: original | masked
result: AnalysisResult 1.0
```

분석 입력 문맥의 기관·사용자·세션은 scope와 같아야 한다. 방향은 input이며 목적지와 수신 시각이
필요하다. scope는 인증·라우팅 계층이 확인한 값이다. 분석 결과 자체만으로 인증을 대신하지 않는다.

### 분류기 연동

같은 프로세스에서 팀 정책을 설정하면 `/internal/analyses`가 분석과 분류를 한 트랜잭션에 저장한다.
별도 프로세스에서 분류할 때는 해당 분석을 먼저 등록한 뒤, 분류기가 반환한 모델을 그대로 전송한다.

```python
result = classify(analysis, policy)
response = client.post("/internal/classifications", json=result.model_dump(mode="json"))
response.raise_for_status()
```

여기서 `client`는 관리자 서버와 `X-Ingest-Token`이 설정된 내부 HTTP 클라이언트다.
결과에 포함된 `analysis_id`, `input_id`, 분석 상태와 근거 좌표는 등록된 분석에 대응해야 한다.
같은 분석·정책 ID·정책 버전의 동일 결과를 다시 보내면 200, 내용이 다르면 409다.
요청 상세의 `analyses[].classifications`에는 해당 분석 버전의 결과가 들어간다.
빈 배열은 분류 미수신을 뜻한다. 결과가 있고 `recommended_grade=null`이면 분류기가 판단을 보류한 것이다.
`review_required`, `reason_codes`, `evidence`로 검토 여부와 근거를 확인한다.
분류 결과는 정책 판정의 `original_grade`나 `effective_grade`를 설정하지 않는다.

**정보 결합 위험 평가**를 기록하려면 먼저 평가에 사용한 분석을 등록한다. 평가 생산자는 같은 송신 후보로 팀 엔진이 발급한 결과와 해당 후보의 관측 시각을 보낸다.

```python
response = client.post(
    "/internal/risk-assessments",
    json={
        "pending_observed_at": pending.observed_at.isoformat(),
        "result": assessment.model_dump(mode="json"),
    },
)
response.raise_for_status()
```

요청 상세의 `analyses[].risk_assessments`는 해당 분석에 연결된 평가를 최근 평가 시각순으로 반환한다. 각 평가에는 당시의 위험 상태, 평가 범위, 정책 근거, 대상별 등급 권고와 검사 공백이 들어 있다. 빈 배열은 이 본문에 대해 수신한 평가가 없다는 뜻이다. 서버 판정과 실제 전송은 각각 기존 판정·전송 경로에서 기록한다.

`DecisionIngest`:

```text
decision_id, request_id, analysis_id: UUID
action: ALLOW | MASK | BLOCK | HOLD
reason_code: 1–80자 [a-zA-Z0-9_.-]
policy_version: 1–80자
created_at: timezone 포함 ISO datetime
original_grade?, effective_grade?: C | S | O | null
```

MASK의 analysis_id는 원본과 다른 입력 ID 및 내용으로 다시 분석한 최종 마스킹본이다.
같은 request에 원본 분석도 있어야 한다. 아직 구현되지 않은 등급은 null로 보낸다.

`TransmissionIngest`:

```text
event_id, attempt_id, request_id: UUID
decision_id?, payload_analysis_id?: UUID | null
payload_text_hash?: SHA-256 소문자 64자리 | null
outcome: NOT_FORWARDED | UPSTREAM_RESPONDED | UPSTREAM_UNCONFIRMED
observed_at: timezone 포함 ISO datetime
upstream_status?: 100–599 | null
actual_recipient_scope_id?: string | null
verified_delivery: boolean = false
```

`attempt_id`는 네트워크 전송 시도, `event_id`는 그 시도에 대한 관측 이벤트다. 동일한 관측의 재전송은
같은 event_id를 사용한다. 불확실한 시도가 뒤늦게 확인되면 같은 attempt_id의 새 이벤트로 보낸다.
이미 확인한 시도를 다시 미확인·미전송으로 바꾸거나 본문·수신 범위를 바꿀 수 없다.
다른 요청·판정·분석의 ID를 섞을 수 없으며 BLOCK/HOLD를 전달된 것으로 기록할 수 없다.
본문 분석 전에 DIFC가 HOLD 또는 BLOCK으로 종료한 요청도 프록시가 관측한 `NOT_FORWARDED`를 수집할 수 있다. 같은 요청에 저장된 정확한 `decision_id`가 필요하다. 본문 ID·해시, 수신 범위, HTTP 응답 상태는 생략하고 `verified_delivery=false`로 보낸다. 목록과 상세에는 미전송으로 표시되고 노출 이력은 늘지 않는다.

`UPSTREAM_RESPONDED`는 서버 응답 관측이며 전달 내용·수신 범위의 증빙을 자동 생성하지 않는다.
`verified_delivery=true`에는 정확한 payload 분석, 그 텍스트의 SHA-256, 실제 수신 범위와 응답 관측이
필요하다. 해당 분석에 연결된 사실만 confirmed에 포함한다. MASK 원본은 노출 이력에 들어가지 않는다.

## 범위별 조회

`/internal/exposure-state`의 필수 query는 scope의 네 필드다. 누락·공백 범위를 합치지 않는다.
반환은 `confirmed`, `uncertain`, `issues`, `coverage: partial`, `source: administrative_audit`이다.
`NOT_FORWARDED`는 양쪽에서 제외한다. 미확인 전달·분석 누락·불완전 분석·수신 범위 불일치는 issues에 남긴다.
이 API는 기존 증거 저장소의 스냅샷, 배타 예약, 송신 승인 토큰을 발급하지 않는다.

조회 API는 로컬 관리자에게 원문을 보여준다. 공개 네트워크용 인증·사용자별 권한 모델은 포함하지 않는다.
