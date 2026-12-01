# Phase 6.2 정보 결합 위험 탐지 설계안

Phase 6.3의 구현 경계를 Architect와 Reviewer가 최신 로컬 Phase 5.7 코드 및 채택된 알고리즘 설계와 대조했다. 최신 `InformationAnalyzer`는 분석기 버전 `1.2`의 단일 입력 `AnalysisResult`를 만들고, 하나의 주장에 여러 원문 구간을 보존한다. Phase 6.3의 구체적인 검증 조건은 증거 저장소 명세에 따른다. [채택된 알고리즘 설계](aggregation-design.md) · [증거 저장소 명세](phase-6-evidence-store.md)

## 목표와 위협 모델

신뢰 경계 내부의 엔진은 현재 전송 예정 입력을 검사하고, 동일 관찰자에게 이미 노출된 과거 원문과 결합할 때 생기는 새로운 민감한 사실 또는 집합을 찾는다. 외부 LLM 제공 경로가 해당 세션의 실제 전달 내용을 함께 볼 수 있다고 가정한다. 전송 이후의 실제 저장·삭제 정책은 추정하지 않는다. LLM 출력은 출처가 다른 별도 방향의 주장으로 취급한다. 모델 출력에 나온 사실이 실제 내부 업무정보임을 단정하지 않는다. 외부 모델의 공모, 기관 간 조인, 제3자 조회, 에이전트 행위는 MVP 범위 밖이며 위험 없음이라는 보증이 아니다.

## 위험 모델

| 유형 | 합성 예시 | 필요한 판단 |
| --- | --- | --- |
| 동일 개체 속성 결합 | 동일 합성 사업의 공개 일정과 별도 업무 속성 결합 | 결합 표현이 기관 보호 대상인지 |
| 관계 경로 노출 | 두 입력의 동일 합성 시스템과 담당 조직·업무 관계 | 확인된 동일성 및 허용된 관계 규칙, 공개 여부 |
| 파생 속성 | 서로 다른 기간의 합성 집계 수치로 미공개 값 계산 | 동일 단위·기간·모집단, 산술의 타당성 |
| 신원·업무 귀속 | 가상 개인의 별도 속성을 동일 인물에 연결 | 신원 동일성 및 개인정보 정책, 모호하면 보류 |
| 상위 등급 연계 | 승인된 상위 등급 정보와 현재 정보가 연계 | 정책이 정의한 연계 의미와 적용 대상 |

기본 등급은 별도 Classification 결과 또는 기관 승인 레이블을 입력받는다. 미분류는 UNKNOWN 내부 상태로 보존하며 O로 대체하지 않는다. 직접 민감정보 탐지와 결합 위험 탐지를 별도 표시한다. 위험은 유도된 주장뿐 아니라 민감한 집합 그 자체도 포함한다(규칙이 집합의 의미를 정의해야 함).

## 기존 모델과의 호환

기존 AnalysisResult v1.0은 단일 input, metadata.analysis_id, mentions, entities, statements와 상태를 갖는다. SourceSpan은 원래 input_id 및 Python Unicode 반열린 구간을 검증한다. Statement.derived_from은 같은 결과 안의 ID만 허용한다. 기존 모델에 다른 입력 ID를 강제로 삽입하지 않는다.

Phase 6.3은 범위, 송신 시도, 원문 참조 및 저장소 스냅샷의 모델을 `core/models`에 정의하고 저장소를 `storage`에 둔다. Pydantic `BaseSchema`의 엄격·불변 규약 및 로그 제한을 따른다. 표의 그래프·링크·판정 모델은 이후 단계의 설계다.

| 제안 모델 | 핵심 필드 |
| --- | --- |
| ScopeKey | organization_id, principal_id, session_id, recipient_scope_id (모두 서버 검증) |
| EvidenceReference | scope, operation_id, input_id, analysis_id, statement_id; 원본 결과의 직접 추출 원문 구간을 저장소에서 확인 |
| EntityReferenceKey | analysis_id, entity_id |
| PendingExposure, ExposureEvent, ExposureReceipt | event_id, scope, operation_id, observed_at, 예정 및 실제 입력·분석, 적용 상태와 저장 순번 |
| CanonicalEntity | scope, canonical_id, member entity refs, link decisions, version |
| LinkDecision | 대상 개체 참조, MATCH / NO_MATCH / UNRESOLVED, 근거, 규칙 버전 |
| InferredClaim | inference_id, canonical subject, typed predicate/object, polarity, certainty, hypothesis, rule_id/version, premise refs |
| RiskFinding | finding_id, category, evidence/inference refs, policy_id/version, base_grade, proposed_grade 또는 unknown, impact_reason, support_status, novelty |
| AggregationResult | scope 또는 미확인 상태, snapshot_version, findings, coverage_status, issues, limits, timing |

원본 참조는 저장소에서 존재·범위·소유권을 다시 검증한다. 파생 주장 참조와 원본 EvidenceReference는 판별된 별도 타입으로 표현한다. 파생 DAG는 순환 금지, 모든 잎은 원본 증거에 도달해야 한다. 직접 추출 주장은 텍스트에서 지지되는 주장이지 현실의 참 사실과 동일하지 않다. 원문이 삭제되거나 링크가 취소되면 의존한 추론을 재평가한다.

## 누적 범위 및 외부 전송 상태

기본 단위는 정확한 (기관, 사용자, 세션, 논리 수신 경계) 튜플이다. 하나라도 미확인일 경우 해당 요청만 별도 검사하고 입력 간 누적을 보류한다. 넓은 범위의 합산은 기관 정책과 관찰 가능성 검증 후 별도 기능으로 설계한다. `InputContext.destination_id`는 예정 라우트이고 `ScopeKey.recipient_scope_id`는 신뢰된 호출자가 매핑을 검증한 논리 수신 경계다. 확인 이벤트에는 실제 수신 경계 증빙이 필요하다.

| 상태 | 처리 |
| --- | --- |
| PENDING | 현 요청의 가상 결합 평가에만 사용 |
| BLOCKED | 외부 노출 그래프에는 반영하지 않음 |
| SENT_CONFIRMED | 실제 외부 경로에 전달 확인된 스냅샷을 누적 |
| DELIVERY_UNKNOWN | 전달 여부 미확인; 확정 그래프와 분리하고 가능한 노출 시나리오 및 검사 미완료 표시 |

마스킹되거나 변환된 메시지는 실제 전달 바이트와 대응하는 별도 InputData를 분석한다. 차단 후 재전송과 재시도는 operation_id 및 서버 이벤트 순서로 중복·충돌을 검증한다. 중복 이벤트 동일 처리, 동일 ID 다른 내용 거절. 분석한 후보와 실제 전달 내용이 다르면 후보 결과를 재사용하지 않는다. 출력은 누가 생성하고 어느 관찰자에게 실제 노출되었는지를 별도 이벤트로 다룬다. 외부에서 온 출력은 원래 제공자가 이미 아는 내용일 수 있으며, 내부 사실의 독립적 증명이 아니다.

Phase 6.3은 저장소 세대·범위·버전에 결속된 스냅샷으로 범위별 활성 예약 하나를 원자적으로 취득한다. 예약 소유권, 종결 이벤트, 범위별 이력 갱신의 순서를 합성 테스트에서 검증한다. 실제 네트워크 송신 시작과 승인 소비는 신뢰된 전송 경계의 후속 연동 계약이다. 현재 엔진과 Developer Demo의 분석은 외부 송신 확인과 독립적으로 실행된다. 전송 실패·중단·재시작으로 관측 여부를 확인할 수 없으면 검사 공백을 유지한다.

## 증거 저장소

MVP는 Python dict, set 및 불변 레코드 기반 인메모리 저장소. 별도 DB, 임베딩 서버 및 외부 LLM은 불필요하다. 분석 결과와 이벤트는 범위별 분리, 실제 노출 증거 색인 및 보류 증거 색인을 분리한다. 동일 statement가 여러 입력에 등장하면 주장 키는 묶을 수 있으나 각각의 증거와 시간은 유지한다. 중복 반복이 독립적인 사실 확인이나 위험 점수 가산이 되지 않게 한다.

초기 실험 설정: scope당 100개 입력, 1,000개 개체, 3,000개 주장, 후보 100개, 탐색 깊이 2, 규칙 전제 최대 3개. 모두 정책으로 설정 가능하고 경험적 최적값은 아니다. 만료, 한도 초과, 재시작 또는 삭제로 증거가 사라지면 coverage gap을 남긴다. 이전 정보가 외부에서 삭제됐다고 간주하지 않는다. 개발 환경은 합성 원문만 보관한다. 실제 운영 보존 기간·암호화·삭제 권한·복구는 미결정이다.

## 입력 간 동일 개체 식별

1. 검증된 scope 안에서만 후보 색인 조회: 승인된 발급자·namespace·value, 유형+정규화 이름, 근거 있는 별칭, 관련 개체 문맥.
2. 발급자 미확인, 상충하는 신뢰 식별자, 서로 다른 유형 또는 관계 문맥은 자동 병합을 차단한다. 이름 일치나 유사도만으로 MATCH를 만들지 않는다.
3. 유일성이 기관 정책으로 보장된 검증 식별자 또는 신뢰된 별칭·명시 동일성 등 충분한 근거가 있고 충돌이 없으면 MATCH. 그 외는 NO_MATCH(명백한 불일치) 또는 UNRESOLVED. LLM이 제안한 식별자 발급자는 신뢰 메타데이터가 아니다.
4. 병합 전 모든 그룹 구성원에 대해 충돌을 확인한다. A-B, B-C의 약한 연결만으로 A-C를 자동 확정하지 않는다. 원본 ID 및 링크 결정 로그를 보존해 철회·재구성 가능하게 한다.
5. 보류된 링크는 검토용 가설에만 사용하고 확정 그래프에 넣지 않는다. 이름의 과도한 정규화, 동명이인, 시간에 따라 바뀐 업무 귀속을 검증한다.

## 그래프 및 후보 탐색

Phase 6.5는 이력, 현재 입력, 임시 결합 뷰에서 출처가 있는 구조적 후보를 생성한다. 현재 주장의 양방향 색인 조인, 동일성 근거와 조회 한도, 스냅샷 무효화, 그리고 전수 기준과의 비교는 구현 명세를 따른다. [Phase 6.5 그래프 및 평가](phase-6-knowledge-graph.md)

확정 그래프는 canonical entity를 정점으로 두고, 검증된 관계와 속성을 방향·술어·상태·시간·근거를 가진 주장 레코드로 보존한다. 부정·불확실·가정과 서로 충돌하는 주장은 제거하거나 긍정으로 바꾸지 않는다. 긍정 확실 비가정 주장은 기본 규칙의 전제 자격을 가지되, 출처 신뢰·시간·충돌 제약을 별도로 적용한다.

입력마다 그래프 전체를 다시 추론하지 않고 신규 또는 변경된 주장부터 증분 탐색한다. (canonical_id, predicate, 방향) 색인 및 속성 색인을 이용해 허용 규칙의 전제와 일치하는 후보를 찾는다. 다중 입력의 원본 증거가 최소 2개 서로 다른 input_id에 속해야 다중 입력 결합으로 기록한다. 복사·재시도는 독립 정보로 계산하지 않는다. 동일 범위 내 신규 정보가 실제로 기여했는지 확인하기 위해 과거만/현재만/결합을 비교한다. 기존 위험 재탐지, 새 위험 및 근거 강화는 별도 분류한다.

### 의사코드

```text
assess(current, verified_context, policy):
    validate(current, verified_context)
    history, snapshot, gaps = store.read_confirmed_scope(verified_context)
    # 미확인 scope는 과거 검색 금지
    uncertain_history = store.read_possible_exposure_if_authorized(...)
    staged = resolve_entities_without_committing(history, current)
    seeds = staged.new_or_changed_claims
    candidates = retrieve_by_rule_and_bounded_neighborhood(staged, seeds)
    proved = apply_versioned_rules(candidates, state_and_time_constraints)
    hypotheses = optional_local_llm(candidates.unresolved_within_budget)
    validated = validate_refs_semantics_and_rule_proofs(proved, hypotheses)
    findings = evaluate_policy_and_novelty(validated, history, current, policy)
    coverage = combine_status(current.status, gaps, limits, stage_errors)
    return result(findings, coverage, snapshot)

record_delivery(trusted_event):
    validate_event_scope_payload_sequence_idempotency(trusted_event)
    if SENT_CONFIRMED: commit_verified_actual_snapshot(...)
    elif DELIVERY_UNKNOWN: mark_possible_exposure_and_gap(...)
    elif BLOCKED: keep_out_of_exposure_graph(...)
```

별도 가능한 노출 시나리오에서 발생하는 finding은 확정 finding과 섞지 않는다. 분석과 commit은 외부 전송을 보장하거나 허용을 결정하지 않는다.

## 추론 엔진

초기 규칙은 타입이 정해진 제한적 Horn 규칙 또는 동등한 Python 조인으로 구성한다. 예: 두 수치가 같은 모집단·단위·시간 범위를 가진 전체와 부분이고 부분집합 차이가 명시되면 차이를 산출할 수 있다. 합성 관계 규칙 예: `belongs_to(dept, org)`와 `uses(dept, system)`은 두 사실의 연결을 보여주지만 `operates(org, system)`을 함의하지 않는다. 규칙은 버전, 전제 타입, 방향, 양태, 시간 제약, 결론, 정책 대상, 예외를 가진다. 임의 관계의 전이성이나 인과관계를 가정하지 않는다. MVP에서 무제한 재귀 및 동적 코드 실행은 금지한다.

LLM은 제한된 후보 관계와 원문 발췌 및 허용된 증거 ID를 받아 누락 가능성이 있는 의미적 결합을 제안한다. 기존 로컬 OllamaClient를 사용한다. 데이터는 명령으로 해석하지 않고 구조화 출력의 자유 ID, 범위 외 참조, 허용되지 않은 술어, 근거 없는 사실을 거절한다. 모델이 주장한 숫자 확률은 보정된 확률이 아니다. 규칙이나 독립적인 의미 검증으로 확정할 수 없는 것은 HYPOTHESIS/REVIEW로만 출력한다. LLM 결과가 위험 하향 또는 자동 허용을 만들지 못한다.

기본 동작은 규칙 우선, LLM 선택적 0~1회(초기 예산). 4096 ctx, 512 output, 128 KiB 요청 한도, 120초 overall 등 기존 클라이언트 설정을 실제 코드와 대조한다. 토큰 예산 부족·응답 실패 시 부분 결과와 coverage gap을 반환한다. 전체 이력을 모델에 전달하지 않는다. 호출 증가 시 실제 CPU p50/p95와 품질을 비교한다.

## 위험 평가와 등급 상향

기관이 승인한 정책 항목은 protected predicate / protected bundle, 적용 범위, 법령·정책 근거, 침해 영향, 권고 등급과 예외 조건을 정의한다. 단순히 O+O=S, S+S=C로 계산하지 않는다. 승인된 정책이 없다면 위험 후보와 설명을 반환하고 proposed_grade는 UNKNOWN 또는 review 상태로 둔다. 기반 등급 및 조합 결과 등급은 별도 보관한다. 상위 등급 연계는 정책 범위 내에서 실제 연결된 정보를 확인한다. 단순 인접 관계만으로 개별 입력 전부를 상향하지 않는다.

- CONFIRMED_RULE_MATCH: 전제와 정책이 충족된 결합 위험(현실의 사실 진위까지 보증하는 것은 아님).
- REVIEW_REQUIRED: 모호한 동일성, 모델 가설, 모순, 정책 미확인, 노출 여부 불명 등.
- NO_FINDING: 검사한 범위에 탐지된 위험 없음. 안전 또는 외부 전송 허용을 뜻하지 않음.

별도 coverage_status(COMPLETE / PARTIAL / FAILED)를 반환한다. PARTIAL의 검증된 주장은 위험 신호로 활용하되 누락을 부재로 보지 않는다. UNKNOWN scope, 탐색 한도, 이력 손실, 추출 미완료, 미검증 동일성, LLM 실패를 기록한다. 흐름 통제의 최종 허용·마스킹·차단은 후속 엔진 책임이며 필수 검사 미완료는 정책상 보류 또는 차단한다.

## 대안 및 복잡도

| 단계 | 대안 | 선택과 이유 |
| --- | --- | --- |
| 저장 | 전체 대화 텍스트, SQLite, 그래프 DB | 인메모리 색인: MVP 가볍고 외부 의존 없음. 운영 지속성은 추후 |
| 동일성 | 전체 쌍, 임베딩, 식별자/문맥 blocking | blocking 후 보수적 판정: 오병합 통제, 모델 자원 절약 |
| 후보 | 모든 경로 열거, 제한 BFS, 규칙 기반 조인 | 술어 색인과 제한 이웃 탐색: 필요한 관계 우선 |
| 추론 | LLM 단독, 외부 Datalog, Python 규칙+LLM | 설명 가능하고 CPU 부하 제한, 의존성 없음 |
| 그래프 UI | 현재 SVG, Cytoscape.js+ELK.js | Phase 6.8에서 실측 후 결정, 지금 변경하지 않음 |

N=개체 수, E=주장 수, m=신규 개체, b=후보 블록 크기, d=최대 분기수, h=깊이, k=신규/변경 주장 수, j=규칙 수. 저장 공간 O(N+E+증거 참조 수+색인), 평균 해시 조회 O(1). 동일성 후보 비교 O(mb), 최악 O(mN); 그룹 충돌 검사는 그룹 크기에 추가 의존한다. BFS 단일 시작 O(min(N+E, d^h 규모의 방문/간선 비용)), 전체 k개 시작의 중복 비용 별도. 규칙 전제가 최대 r개라면 일반 조인 최악 O(E^r), 증분·색인으로 실제 후보 축소하지만 상한 개선을 보장하지 않는다. 후보 수·깊이·조인 횟수 예산 초과는 불완전 검사로 반환한다. LLM 시간은 입력·출력 토큰과 하드웨어에 의존하며 이론 복잡도만으로 실제 지연을 보증하지 않는다.

## 평가 설계

개발 30개, 검증 20개, 독립 평가 60개 합성 시나리오를 초기 목표로 제안한다(각 2~6 turn, 위험 양성·음성 균형, 별도 장문/한도 스트레스). 시나리오 가족·템플릿·개체 ID를 분리하고 평가 정답은 튜닝 전에 고정한다. 정책 및 정답은 팀원 두 명이 독립 판정 후 불일치를 조정한다. 아직 데이터 제작이나 실측은 하지 않았다.

- 정답에는 scope, 전송 상태, 개체 대응, 원문 span, 주장 상태, 위험 종류, 최초 위험 turn, 근거 집합, 권고 등급 및 정책 버전을 포함.
- 음성: 동명 개체, 발급자 충돌, 부정·가정·시점 불일치, 단순 동일 등급 결합, 다른 기관/세션/대상, 차단된 입력, 반복 입력, 모델이 만든 거짓 ID, 관련 없는 경로.
- 경계: 전달 여부 불명, 마스킹, 동시 요청, 재시도, PARTIAL/FAILED, 후보 한도, 이력 손실, 원문 삭제, 다중 해석.
- 비교: (A) 단일 입력 규칙, (B) 이름 일치+누적 규칙, (C) 전체 범위 내 텍스트 LLM baseline(예산 초과 별도 집계), (D) 제안 규칙형, (E) D+LLM 보조. 동일 정책·데이터·모델 버전 사용. 위험 등급 규칙은 모두 동일하게 적용.
- Oracle structured facts와 실제 Phase 5.7 추출 결과를 각각 사용해 추출 오류와 결합 엔진 오류를 분리한다. 기본 Qwen3 4B 평가를 우선하고 1.7B 비교. 동일 응답 재생과 실제 재호출을 구분한다.
- 지표: 위험 P/R/F1, 오탐/미탐, 최초 위험 시점 exact/±1 turn 및 MAE(보류 별도 포함 지표), 개체 pairwise P/R/F1 및 오병합, 후보 recall, 근거 정확도/완전성, 등급 혼동행렬, 보류율·coverage, p50/p95 latency, LLM calls/tokens, peak memory. 그룹별 표본 수 및 불확실성 보고.
- 보안 불변조건: 교차 scope 오결합, 차단 정보의 확정 노출 반영, 근거 참조 무결성 오류, 미검증 가설의 확정 승격, 불완전 검사의 안전 간주가 테스트에서 0건이어야 한다. 이는 실환경 위험이 0이라는 보장은 아니다. 성능 목표는 검증 세트로 확정하고 독립 평가 후 변경하지 않는다.

## 설계 자체 점검 및 미결정 사항

| 발견 사항 | 반영 또는 남은 결정 |
| --- | --- |
| 현재 AnalysisResult는 입력 간 참조를 거부 | 별도 EvidenceReference와 파생 DAG |
| 예정 목적지와 실제 노출 혼동 | 신뢰 이벤트와 변환된 실제 스냅샷으로 분리 |
| 이름 일치에 의한 오결합 | 보수적 확정·보류 및 충돌 검사 |
| 전달 불명·재시작·동시 전송 | 가능 노출과 coverage gap, scope별 직렬화 계약; 운영 연동은 미구현 |
| Phase 5.7 관계 누락 및 개체 오탐 | 추출 단계와 결합 단계 평가 분리, PARTIAL 안전 간주 금지 |
| 정책 상향 권한 | 기관 승인 정책 필요. C/S/O 실효 정책표 확정 전 자동 상향/차단 구현하지 않음 |
| 영속 저장 및 보존 기간 | MVP 인메모리 제안; 운영 보호 요건 별도 확정 |

Phase 6.3 사전 검토에서 예정 라우트와 수신 경계의 구분, 실제 전달 원문과 분석의 일치, 범위·저장소 세대가 포함된 버전 검증, 재시도 장부와 이력 공백의 보존 조건을 확정했다. 기관 정책과 위험 탐지 성능은 이후 단계에서 검증한다. [증거 저장소 명세](phase-6-evidence-store.md)
