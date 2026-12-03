# 개발 진행 계획

## Phase 1. 개발 환경 구성

- [x] Python 3.12 및 uv
- [x] pyproject.toml 및 uv.lock
- [x] 보안 엔진 패키지 구조
- [x] 기본 패키지 테스트
- [x] 개발 브랜치 구성

## Phase 2. 에이전트 개발 환경

- [x] Supervisor 작업 지침 작성
- [x] 커스텀 에이전트 설정 작성
- [x] 에이전트 호출 및 협업 검증
- [x] 읽기 전용 작업을 통한 에이전트 병렬 실행 검증 ([ADR-006](decisions.md#adr-006-multi-agent-개발-방식))

## Phase 3. 공통 데이터 모델

- [x] 선행 기술 및 표준 검토
- [x] [데이터 모델 설계 명세](data-model.md) 작성
- [x] 구현 전 설계 검토 및 보완 사항 재검토
- [x] base.py
- [x] enums.py
- [x] context.py
- [x] information.py
- [x] analysis.py
- [x] 공개 인터페이스 구성
- [x] 정상 및 비정상 데이터 테스트
- [x] JSON 직렬화 및 참조 무결성 검증
- [x] 구현 독립 검토 및 전체 검증 (pytest 80개, Ruff 린트 및 포맷 검사 통과)
- [x] 외부 코드 검토 보완 및 독립 재검증 (pytest 129개, Ruff 린트 및 포맷 검사 통과)

## Phase 4. 내부 LLM 연동

- [x] 모델 및 실행 환경 조사와 [로컬 CPU 사전 성능 평가](llm-evaluation.md)
- [x] [공통 LLM 인터페이스](llm.md)
- [x] Ollama 클라이언트와 로컬 전송 경계 ([ADR-010](decisions.md#adr-010-내부-llm-전송과-출력-검증-경계))
- [x] 구조화 응답 검증
- [x] 타임아웃 및 오류 처리
- [x] 독립 코드 검토 및 재검토, pytest 단위 테스트 218개, Ruff 린트·포맷 및 `git diff --check` 통과
- [x] 기본 모델과 비교 모델에서 합성 데이터 통합 테스트 통과 및 CPU·4096토큰 컨텍스트 확인
- [x] 외부 코드 검토 보완 및 독립 재검토 완료. 128 KiB 요청 본문 상한, 루트·중첩 응답 모델의 미정의 필드 거부, 환경변수 적용 방법 문서화. 단위 테스트 225개, Ruff 린트·포맷, `git diff --check`, Ollama 0.40.19의 기본·비교 모델 합성 통합 테스트 각각 1개 통과

## Phase 5. 공통 정보 분석

- [x] LangExtract, GLiNER, GLiREL, MinIE, BIPIA 논문·소스 검토 및 설계 사전 검토 ([선행연구](extraction-research.md))
- [x] 내부 LLM 원시 응답과 검증된 공통 분석 결과의 취급 경계 분리
- [x] 순차 입력 분할, 독립 규칙 후보와 LLM 추출 통합
- [x] 정규화 이전 원문 스냅샷과 인용·좌표 대응 검증
- [x] 개체·술어 어휘 및 값 정규화, 현재 입력 안의 명시적 별칭 식별
- [x] Phase 4 합성 회귀, MockTransport 오류·부분 실패와 HTML·SVG 이스케이프 검증
- [x] [시연 및 평가 실행 가이드](extraction-guide.md)
- [x] 실제 Ollama CPU에서 통합 2개 및 합성 31개 순차 검증. 최종 13개의 상태 포함 주장 F1 51.9% / 72.7% ([평가 결과](extraction-evaluation.md#실제-cpu-ollama-결과))
- [x] [루프백 Playground](extraction-guide.md#브라우저-developer-demo)와 동일 호출 검증 비교 구현. 기본 pytest 351개와 실제 Ollama Playground HTTP 통합 2개 통과. Chrome에서 실제 분석 진행·결과, 관계 그래프, JSON 복사, 초기화, 마크업 안전 표시 검증
- [x] 용도·방향 조사까지 포함된 원시 이름을 관계의 주체로 확정하는 경우 보완 및 검증
- [x] 공통 분석 모듈의 통합 검증 및 잔여 결함 보완 기록 ([분석 명세](extraction.md) · [Phase 5.5 평가](phase-5-5-evaluation.md))

## Phase 5.5. 분석 정확도와 Developer Demo

- [x] [선행연구](phase-5-5-research.md)와 절·논항 검증 설계
- [x] 복합절의 긍정·부정, 생략 논항, 귀속이 명시된 속성 및 진단 상세화
- [x] Playground의 반응형 개요·원문 근거·방향 그래프·표·진단·JSON
- [x] 실제 Ollama와 Chrome, 동일 응답 재생 및 재호출 비교, 독립 코드 검토와 수정 ([Phase 5.5 평가](phase-5-5-evaluation.md))
- [x] Playground 직접 입력과 결과 중심 UI 검증. Chrome 390·768·1280·1920·2560·3840px에서 빈 화면, 개요 및 방향 그래프 확인. 실제 Ollama 두 모델, 그래프 선택·원문 근거·진단·JSON, 입력 한도와 오류 처리 검증 및 독립 재검토 완료. pytest 기본 385개와 실제 Ollama 통합 4개, Ruff 린트·포맷 및 `git diff --check` 통과. [실행 가이드](extraction-guide.md#브라우저-developer-demo)

- [x] Playground의 페이지·탭 제목을 Developer Demo로 정리하고 상단 루프백 배지를 제거했다. HTTP 응답의 HTML과 기존 루프백 보안 검증을 확인했다. 독립 검토, pytest 385개, Ruff 린트·포맷 검사를 통과했다.

- [x] Developer Demo의 분석 전 화면 높이 대응을 개선했다. Chrome 100%에서 1280 × 720부터 3840 × 2160까지 지정한 다섯 뷰포트와 각 높이를 120px 줄인 콘텐츠 영역에서 세로 스크롤 없이 입력창, 두 버튼과 패널 하단을 확인했다. 80%·125% 배율 및 모바일, 낮은 화면의 스크롤과 실제 Ollama 분석 결과의 관계 그래프·진단·JSON을 검증했다. 독립 검토, pytest 385개 및 Ruff 린트·포맷 검사를 통과했다.

- [x] Developer Demo의 실행 파일, 정적 리소스 경로, 테스트 및 실행 가이드 명칭을 통일했다. 루프백 서버의 시작 출력, Chrome 100% 배치와 Qwen3 두 모델의 실제 분석, 관계 그래프·근거·진단·JSON을 확인했다. 독립 검토, pytest 기본 385개와 실제 Ollama 통합 4개, Ruff 린트·포맷 및 `git diff --check`를 통과했다. [실행 가이드](extraction-guide.md#브라우저-developer-demo)

## Phase 5.7. 한국어 자연어 정보 추출 개선

- [x] 지정 문장의 실제 모델 실패 재현, 선행연구 조사, 원문 기반 논항·절 설계 ([Phase 5.7 평가](phase-5-7-evaluation.md))
- [x] 사용 관계, 복합 명칭, 조직 계층, 논항 생략과 같은 문장 안의 지시 표현 검증 및 세 차례 독립 검토 ([ADR-016](decisions.md#adr-016-격조사와-명사구에-근거한-한국어-논항-해석))
- [x] 개발 5건과 독립 평가 12건의 실제 Ollama 전후 비교. 독립 개체·속성·관계 F1 각각 66.7%, 100%, 78.3% ([실측 및 한계](phase-5-7-evaluation.md#실제-모델-전후-결과))
- [x] pytest 기본 420개, 실제 Ollama 통합 4개, Ruff 린트·포맷 검사 및 `git diff --check` 통과. Chrome Developer Demo의 4B 결과에서 개체 4개, 방향 관계 3개, 지시 표현과 선행사 근거를 확인했다.
- [x] **분석기 1.4 운영·점검 일정 복구.** Researcher 조사, Architect 설계, Developer 실측·구현 및 Reviewer 독립 검증을 완료했다. 두 모델의 독립 40건씩에서 일정 적중 2/6 → 3/6을 확인했고 최종 주장 오탐과 좌표 오류는 0건이었다. Phase 5.7 실제 응답 17건 회귀, 기본 pytest 747건, 실제 Ollama 통합 8건과 자연어 추출의 그래프·추론·위험 평가 연동을 검증했다. 전체 포맷 검사에는 기준선의 위험 평가 파일 차이 한 건이 남았다. [비교와 회귀 결과](extraction-optimization-evaluation.md) · [ADR-025](decisions.md#adr-025-완결-원문-구문에-근거한-운영일정-복구)

## Phase 6. 정보 결합 위험 탐지

### Phase 6.1. 선행연구

- [x] 지정 논문 5편과 관련 표준·공개 구현·N2SF 상향 근거를 조사했다. 적용 가능성과 한계를 정리하고 독립 검토에서 원문과 공개 범위를 대조했다. [선행연구](aggregation-research.md)

### Phase 6.2. 알고리즘 설계

- [x] 위협과 정보 결합 시나리오, 전송 이력과 누적 범위, 동명 개체 분리와 입력 간 근거 추적, 후보 탐색과 추론, 위험 및 등급 상향 검토, 미완료 분석 처리, 독립 평가 방법을 설계했다. 독립 검토와 재검토에서 신규성 비교, 최종 송신 승인, 실제 수신 경로 불일치 처리와 상향 판단 조건을 확인했다. [알고리즘 설계](aggregation-design.md) · [ADR-017](decisions.md#adr-017-전송-이력에-근거한-정보-결합-위험-판단)

### Phase 6.3. 정보 누적과 증거 저장소

- [x] 최신 Phase 5.7의 입력·원문 좌표·분석 상태를 대조하고, 논리 수신 경계와 전송 증빙, 예약 및 보존 규칙을 Architect와 Reviewer가 사전 검토했다. [구현 명세](phase-6-evidence-store.md)
- [x] `ScopeKey`, `EvidenceReference`, 전송 상태와 인메모리 저장소를 구현했다. 독립 검토에서 확인한 실제 수신 범위의 검사 공백 누락을 수정하고, 두 범위의 토큰 갱신과 원문 격리를 재검토했다. [ADR-018](decisions.md#adr-018-범위별-증거-이력과-실제-전달-원문의-결속)
- [x] 신규 증거 저장소 테스트 39개를 포함한 기본 pytest 459개, 별도 활성화한 로컬 Ollama 통합 4개, Ruff 린트·포맷 및 `git diff --check`를 통과했다.

### Phase 6.4. 입력 간 개체 식별

- [x] Researcher가 후보 색인, 발급 범위와 관계 특징, 연쇄 병합 및 개체 쌍 평가 연구를 검토했다. Architect가 원본 참조, 확인 이력과 임시 평가, 직접 검증 근거 및 재검증을 설계했다. [식별 명세](phase-6-entity-resolution.md) · [ADR-019](decisions.md#adr-019-검증된-발급-범위와-쌍별-근거에-따른-개체-식별)
- [x] Developer가 동일 개체 식별과 충돌·보류·철회, 증거 저장소 및 토큰 연동을 구현했다. 독립 검토에서 확인한 근거 확장 한도, 긴 이름의 검사 공백, 모델 참조 무결성 및 대기 후보의 마지막 유효성 확인을 보완했다.
- [x] 개발용 신규 테스트 27개를 포함한 기본 pytest 486개, 별도 활성화한 로컬 Ollama 연동 테스트 4개, Ruff 린트·포맷, `git diff --check`를 통과했다. 독립 합성 평가 24개에서 이름 일치 기준과 제안 방식의 F1은 각각 40.0%와 87.0%였고, 오병합은 15쌍에서 0쌍으로 줄었다. [검증 및 평가 결과](phase-6-entity-resolution.md#결과)

### Phase 6.5. 지식 그래프와 결합 후보 탐색

- [x] Researcher가 방향·술어·값 색인과 증분 조인, 단순 경로와 출처 무효화를 조사했다. Architect가 이력·현재·결합 뷰, 현재 주장 양방향 탐색, 근거 중복 처리와 한도를 설계했다. [구현 명세](phase-6-knowledge-graph.md) · [ADR-020](decisions.md#adr-020-원본-근거를-보존하는-현재-입력-중심-그래프-조인)
- [x] Developer가 원본 추적 그래프와 확정·잠재 후보 탐색을 구현했다. 독립 검토에서 같은 인용의 동명 개체 후보 누락, 별칭의 `NO_MATCH` 우회, 인용 지문 반복 계산을 확인하고 수정 및 재검토했다.
- [x] 독립 합성 사례 16개에서 전수 기준과 제안 방식 모두 정답 조합 12개를 회수했다. 기본 pytest 510개, 별도 활성화한 로컬 Ollama 연동 5개, Ruff 린트·포맷 및 `git diff --check`를 통과했다. [비교 평가](phase-6-knowledge-graph.md#결과)

### Phase 6.6.1. 규칙 기반 추론 엔진

- [x] Researcher가 Datalog, Horn 규칙, 지식 그래프, 출처 및 데이터베이스 추론 통제 문헌과 공개 구현을 조사했다. Architect가 H/C/U의 독립 증명, 명시 반증·유효 구간과 별칭 귀속을 설계했다. [선행연구](phase-6-rule-inference-research.md) · [설계](phase-6-rule-inference-design.md)
- [x] Developer가 선언 규칙과 증명 DAG, 대체 증인과 신규성 비교, 확정·잠재·기각 결과, 작업 한도와 스냅샷 무효화를 구현했다. Reviewer의 세 차례 검토를 거쳐 반증 구간, 동일성 가설과 개체 구별, 별칭 유형, 대체 증명 정렬과 재전송 신규성 관련 결함을 보완했다. [ADR-021](decisions.md#adr-021-독립-증명과-원문-근거에-따른-규칙-추론)
- [x] 독립 합성 24개에서 단순 경로와 규칙 기반 추론의 F1은 각각 60.0%, 97.0%였다. 신규 단위 33개를 포함한 기본 pytest 543개, 별도 실행한 실제 Ollama 신규 연동 1개, Ruff 린트·포맷 및 `git diff --check`를 통과했다. [평가와 검증](phase-6-rule-inference-evaluation.md)

### Phase 6.6.2. 로컬 의미 추론과 독립 검증

- [x] Researcher가 그래프 문맥 선별, 모델 제안의 독립 재현, 재식별 위험과 비신뢰 인용 처리를 조사했다. Architect가 후보별 근거 참조, H/C/U 신규성, 검증 단계와 무효화를 설계했다. [선행연구](phase-6-semantic-inference-research.md) · [설계](phase-6-semantic-inference-design.md)
- [x] Developer가 한도 내 Ollama 호출, 의미 결합·반증 제안, 원본·독립 규칙 검증과 중복 제거를 구현했다. 독립 검토 세 차례를 거쳐 후보 우선순위, 현재 반증만 있는 경우, 공통 유효기간과 동일성 가설의 충돌을 보완했다. [ADR-022](decisions.md#adr-022-로컬-의미-제안과-독립-증명의-결속)
- [x] 신규 단위 20개를 포함한 기본 pytest 563개, 별도 실행한 실제 Ollama 연동 7개, Ruff 린트·포맷 및 `git diff --check`를 통과했다.
- [x] 독립 합성 16개에서 4B 하이브리드는 규칙의 확정 5건을 보존했고 규칙 외 잠재 정답 4건 중 3건을 추가했다. 잠재 F1은 규칙 60.0%, 4B 하이브리드 92.3%였다. [모델 비교 평가와 검증](phase-6-semantic-inference-evaluation.md)
- [x] 외부 코드 검토에서 동일 이력을 반복 전송한 뒤 정상 결합 후보가 `EVIDENCE_UNAVAILABLE`로 제외되는 문제를 재현했다. 전송별 원본 참조를 복원하고 반복 주장과 반증의 중복 기여를 방지했다. 독립 재검토, 기본 pytest 570개, 실제 Ollama 연동 7개 및 최종 하이브리드 연동 재실행, Ruff 린트·포맷과 `git diff --check`를 통과했다. [ADR-022](decisions.md#adr-022-로컬-의미-제안과-독립-증명의-결속)
- [x] 유효기간이 다른 반복 지지 근거를 전송 단위로 복원하고, 같은 논리 개체의 반복 반증을 선별·검증한다. Architect 검토와 Developer 구현 후 Reviewer가 전송 혼합, 병합 순서 및 한도 공백을 독립 재검증했다. 신규 회귀 28개를 포함한 기본 pytest 598개, 실제 Ollama 연동 7개, Ruff 린트·포맷 및 `git diff --check`를 통과했다. 기존 독립 16개 사례의 모델 요청과 지표도 동일했다. [설계](phase-6-semantic-inference-design.md) · [재현과 비교 평가](phase-6-semantic-inference-evaluation.md#반복-전송과-유효기간-보완)

### Phase 6.7. N2SF 정보 결합 위험 평가

- [x] 공식 기준, 증빙·정책·권고 모델, 기존 구현 계약 및 비교 평가를 설계하고 독립 재검토했다. [공식 근거와 선행연구](phase-6-risk-assessment-research.md) · [엔진 설계와 검토 결과](phase-6-risk-assessment-design.md#독립-검토) · [비교 평가](phase-6-risk-assessment-evaluation.md)
- [x] **6.7.1 정책 및 분류 증빙 모델.** 정확한 범위, 역할과 위임, 발행·승인, 버전·유효기간, 정정·철회, 수신 접근과 영향 근거, 합성 원장과 정책을 구현했다. 독립 검토와 두 차례 재검토에서 업무 귀속, 승인 계보, 동일 자산의 상충 등급, 스냅샷 간 결과 재사용과 필수 공백을 보완했다. 신규 단위 35개를 포함해 pytest 633개와 별도 실행한 기존 로컬 Ollama 연동 7개, Ruff 린트·포맷 및 `git diff --check`가 통과했다. [구현 명세](phase-6-policy-evidence.md) · [ADR-023](decisions.md#adr-023-공식-상향-사유와-기관의-정보-결합-위험-권고)
- [x] **6.7.2 정보 결합 위험 및 등급 상향 평가 알고리즘.** 원 발급 하이브리드 증명과 정확한 재전송·수신자 조인 증빙으로 제1·2호를 독립 평가한다. 영향 비교, 권고 합성, 반증 및 최신성 경계를 구현했다. 세 차례 독립 검토와 합성 사례 50개, 전체 pytest 693개, 실제 Ollama 연동 7개와 최종 하이브리드 연동 재실행, Ruff 및 `git diff --check`를 통과했다. [구현과 검증](phase-6-risk-assessment-implementation.md) · [ADR-023](decisions.md#adr-023-공식-상향-사유와-기관의-정보-결합-위험-권고)
- [x] **Developer Demo 추출 구조 검증 결함 수정.** 분석기 1.3에서 정상 후보 6/6을 보존하고 오류 후보와 검사 공백을 기록한다. 두 로컬 모델에서 전후를 실측하고 독립 비정상 응답 54건, Phase 5.7 응답 재생 17건, pytest 기본 697건, 실제 Ollama 통합 7건, Ruff 린트·변경 파일 포맷과 `git diff --check`를 확인했다. 전체 Ruff 포맷은 기준 커밋의 `risk/engine.py:499` 포맷 차이 1건을 보고했다. [재현과 실측](extraction-schema-recovery-evaluation.md) · [ADR-024](decisions.md#adr-024-추출-응답의-배열-구조와-후보-검증-분리)
- [ ] **6.7.3 통합 및 검증.** 합성 Classification 발급자와 Flow Control 소비자 사이에서 정확한 시도·근거·정책 버전 결속과 필수 공백 거부를 검증한다. 다섯 비교군을 독립 합성 사례로 평가하고 pytest·Ruff·독립 검토 결과를 기록한다.
- [ ] **후속 운영 연동.** 기관 승인 정책·분류 원장·수신 권위 자료, 실제 Classification 및 Flow Control, 예약 소유자와 정확한 페이로드에 결속된 일회 승인, 지속 전송 장부와 재조정을 별도 개발한다. [연동 계약](phase-6-risk-assessment-design.md#classification-및-flow-control-연동)

### 후속 구현과 검증

- [ ] Phase 6.8. Developer Demo 다중 입력 및 그래프 시각화 검토
- [ ] Phase 6.9. 고정된 독립 합성 사례로 탐지 성능과 안전 경계를 검증하고 로컬 Ollama 비용과 임계값 실측. 결정적 의미 후보 탐색 비교군, 실제 자연어 기반 전체 평가, 모델별 반복 실행 및 입력 접수부터 판정까지의 지연 측정을 포함한다. [평가 설계](aggregation-design.md#phase-69-의미-후보-비교와-전체-경로-평가)

## Current Task

Phase 6.7.2 정보 결합 위험 평가 및 등급 권고 구현과 독립 검증을 완료했다. 다음 구현 항목은 6.7.3 합성 Classification·Flow Control 연동과 다섯 비교군의 통합 평가다. [위험 평가 구현 및 독립 검증](phase-6-risk-assessment-implementation.md) · [비교 평가](phase-6-risk-assessment-evaluation.md)

### 보안등급 분류 정책

- [x] 실제 시연 정책으로 C/S/O, 승인 범위, 보호 정보 혼합, 부분 분석 시 재검토를 합성 입력으로 검증했다. [업무별 정책 검증](classification.md#업무별-정책-검증)
- [x] 내부 검토자료와 공개 승인된 예산 공지에 대한 현재 S 판정을 재현하고, 공개 승인 증빙과 보호 우선순위의 요구사항을 정리했다. [예산 자료 검증](classification.md#예산-검토자료와-공개-공지)
- [ ] 승인 증빙의 발급·조회 주체와 보호 규칙의 예외 범위를 팀에서 확정한다. [ADR-026](decisions.md#adr-026-예산-공개-승인과-보호-규칙의-적용-범위)
- [x] 관리자 감사의 분석 연결 검사와 대시보드 보조 함수에서 O, S와 재검토, C, 미분류 결과를 검증했다. [관리자 연동 기준](classification.md#관리자-api와-대시보드)
- [x] 관리자 API로 합성 분석·분류 4건을 등록하고 임시 SQLite 저장·조회, 중복 재수신 및 Chrome 표시를 검증했다. [로컬 통합 검증](classification.md#로컬-통합-검증)
- [x] 실제 Qwen3에서 시연 정책을 확인하는 명령을 추가하고 합성 사례 8건을 실행했다. [실제 모델 검증](classification.md#실제-모델로-합성-입력-검증)
- [x] IP 주소만 추출된 부분 분석과 정보시스템에 연결된 IP 주장이 있는 부분 분석의 분류 결과를 회귀 테스트로 검증했다. [IP 분류 회귀 검증](classification.md#실제-모델로-합성-입력-검증)
- [x] 성립 요건이 명시된 단일 정보시스템 IP 속성을 원문에서 복구하고, 실제 Qwen3 합성 사례에서 S와 재검토 표시를 확인했다. [IP 분류 실측](classification.md#실제-모델로-합성-입력-검증)
- [x] 정보시스템 IP 문장의 한글 표기·공백·조사 생략을 보완하고, 실제 Qwen3에서 표현 변형과 시스템 미지정 사례 7건을 확인했다. [IP 분류 실측](classification.md#실제-모델로-합성-입력-검증)
- [x] 지정 개인의 평가와 지정 시스템의 운영·점검 일정, 형식이 맞는 Bearer 인증 헤더에 대한 분류와 원문 근거를 합성 자료로 검증했다. 평가·일정은 모의 모델 응답과 공통 분석기를 함께 사용해 확인했다. [업무별 규칙](classification.md#적용-대상이-지정된-보호-정보)
- [x] 실제 Qwen에서 직원 역할이 명시된 등록 개인 평가와 등록 시스템 점검 일정의 S 판정을 확인했다. 이름만 주면 Qwen이 해당 이름을 시스템으로 분류할 수 있다.
- [x] 등록 직원 이름과 급여 금액을 같은 줄에 명시한 입력을 S로 분류하는 원문 규칙을 구현하고 합성 입력으로 검증했다. [등록 직원의 급여](classification.md#등록-직원의-급여)
- [x] 실제 Ollama CLI에서 등록 직원 급여의 S와 일반 급여 문의의 미분류를 확인했다.
- [x] v0.4.1 급여 변형 9개 합성 사례를 분류기로 검증하고, 등록 개인 평가의 주체 유형·부정·가정·불확실성 회귀를 확인했다.
- [x] 로컬 Qwen3 4B에서 v0.4.1 합성 분류를 재검증했다. 전체 23/24건, 급여 6/7건이 기대 판정과 일치했다. [실측](classification.md#v041-qwen3-4b-합성-분류-회귀-검증)
- [ ] 내부 분석 및 정보흐름 통제 담당과 분석 근거와 미분류·재검토 표현을 확정한 뒤 통합 검증한다.
