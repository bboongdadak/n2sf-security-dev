# Administrative audit API v0.1

기존 `AnalysisResult` 1.0을 보존하는 관리·연동용 API다. Python 계약은
`security-engine/src/security_engine/api/admin_models.py`에 있다.

| Method | Path | 역할 |
|---|---|---|
| GET | `/health` | DB 연결 상태, 데모 모드 |
| GET | `/api/overview` | 요청 수, 판정·전송 분포, 불완전 분석, 최근 활동 |
| GET | `/api/requests` | `q`, `action`, `outcome`, `limit`(1–100), `offset` |
| GET | `/api/requests/{request_id}` | 요청 문맥, 분석 목록, 판정 목록, 전송 이벤트, 노출 요약 |
| POST | `/api/browser-link` | 루프백 대시보드의 동일 출처에서 현재 Chrome 확장 ID 전용 판정 쓰기 권한 발급 |
| POST | `/api/browser-observations` | 연결된 확장의 고정 항목 판정 요약 수집. 같은 요청 ID의 동일 재전송은 200 |
| POST | `/internal/analyses` | 검증된 범위와 원본/마스킹 분석 |
| POST | `/internal/classifications` | 등록된 분석에 해당하는 팀 분류기의 ClassificationResult |
| POST | `/internal/decisions` | 판정과 근거 분석 연결 |
| POST | `/internal/transmission-events` | 송신 시도와 관측 이벤트 |
| GET | `/internal/exposure-state` | 정확히 일치하는 범위의 confirmed/uncertain 이력 |

`/internal/*`에는 `X-Ingest-Token`이 필요하다. POST 성공은 신규 201, 동일 재수신 200이다.

확장 기록은 `chrome_extension` 출처와 `BROWSER_ONLY` 전송 상태로 조회된다. 브라우저가 보내는 값은 `request_id`, `observed_at`, 허용 목록의 `provider`와 `reason`이며 서버가 사유를 판정에 매핑한다. 이 기록은 분석 결과나 송신 증빙을 만들지 않는다. 확장 쓰기 권한은 발급받은 확장 Origin에 결속되고 내부 수집 토큰과 별도로 검증된다.
같은 ID의 내용 변경·잘못된 참조는 409, 없는 조회 대상은 404, 유효하지 않은 형식은 422다.
요청 본문은 2 MiB까지 허용하며 검증 오류 응답에 원문을 돌려주지 않는다.

## 입력 계약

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

`UPSTREAM_RESPONDED`는 서버 응답 관측이며 전달 내용·수신 범위의 증빙을 자동 생성하지 않는다.
`verified_delivery=true`에는 정확한 payload 분석, 그 텍스트의 SHA-256, 실제 수신 범위와 응답 관측이
필요하다. 해당 분석에 연결된 사실만 confirmed에 포함한다. MASK 원본은 노출 이력에 들어가지 않는다.

## 범위별 조회

`/internal/exposure-state`의 필수 query는 scope의 네 필드다. 누락·공백 범위를 합치지 않는다.
반환은 `confirmed`, `uncertain`, `issues`, `coverage: partial`, `source: administrative_audit`이다.
`NOT_FORWARDED`는 양쪽에서 제외한다. 미확인 전달·분석 누락·불완전 분석·수신 범위 불일치는 issues에 남긴다.
이 API는 기존 증거 저장소의 스냅샷, 배타 예약, 송신 승인 토큰을 발급하지 않는다.

조회 API는 로컬 관리자에게 원문을 보여준다. 공개 네트워크용 인증·사용자별 권한 모델은 포함하지 않는다.
