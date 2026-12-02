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

- [x] 모델 및 실행 환경 조사와 [로컬 CPU 사전 성능 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/llm-evaluation.md)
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
- [x] 실제 Ollama CPU에서 통합 2개 및 합성 31개 순차 검증. 최종 13개의 상태 포함 주장 F1 51.9% / 72.7% ([평가 결과](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/extraction-evaluation.md#실제-cpu-ollama-결과))
- [x] [루프백 Playground](extraction-guide.md#브라우저-developer-demo)와 동일 호출 검증 비교 구현. 기본 pytest 351개와 실제 Ollama Playground HTTP 통합 2개 통과. Chrome에서 실제 분석 진행·결과, 관계 그래프, JSON 복사, 초기화, 마크업 안전 표시 검증
- [x] 용도·방향 조사까지 포함된 원시 이름을 관계의 주체로 확정하는 경우 보완 및 검증
- [x] 공통 분석 모듈의 통합 검증 및 잔여 결함 보완 기록 ([분석 명세](extraction.md) · [Phase 5.5 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-5-evaluation.md))

## Phase 5.5. 분석 정확도와 Developer Demo

- [x] [선행연구](phase-5-5-research.md)와 절·논항 검증 설계
- [x] 복합절의 긍정·부정, 생략 논항, 귀속이 명시된 속성 및 진단 상세화
- [x] Playground의 반응형 개요·원문 근거·방향 그래프·표·진단·JSON
- [x] 실제 Ollama와 Chrome, 동일 응답 재생 및 재호출 비교, 독립 코드 검토와 수정 ([Phase 5.5 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-5-evaluation.md))
- [x] Playground 직접 입력과 결과 중심 UI 검증. Chrome 390·768·1280·1920·2560·3840px에서 빈 화면, 개요 및 방향 그래프 확인. 실제 Ollama 두 모델, 그래프 선택·원문 근거·진단·JSON, 입력 한도와 오류 처리 검증 및 독립 재검토 완료. pytest 기본 385개와 실제 Ollama 통합 4개, Ruff 린트·포맷 및 `git diff --check` 통과. [실행 가이드](extraction-guide.md#브라우저-developer-demo)

- [x] Playground의 페이지·탭 제목을 Developer Demo로 정리하고 상단 루프백 배지를 제거했다. HTTP 응답의 HTML과 기존 루프백 보안 검증을 확인했다. 독립 검토, pytest 385개, Ruff 린트·포맷 검사를 통과했다.

- [x] Developer Demo의 분석 전 화면 높이 대응을 개선했다. Chrome 100%에서 1280 × 720부터 3840 × 2160까지 지정한 다섯 뷰포트와 각 높이를 120px 줄인 콘텐츠 영역에서 세로 스크롤 없이 입력창, 두 버튼과 패널 하단을 확인했다. 80%·125% 배율 및 모바일, 낮은 화면의 스크롤과 실제 Ollama 분석 결과의 관계 그래프·진단·JSON을 검증했다. 독립 검토, pytest 385개 및 Ruff 린트·포맷 검사를 통과했다.

- [x] Developer Demo의 실행 파일, 정적 리소스 경로, 테스트 및 실행 가이드 명칭을 통일했다. 루프백 서버의 시작 출력, Chrome 100% 배치와 Qwen3 두 모델의 실제 분석, 관계 그래프·근거·진단·JSON을 확인했다. 독립 검토, pytest 기본 385개와 실제 Ollama 통합 4개, Ruff 린트·포맷 및 `git diff --check`를 통과했다. [실행 가이드](extraction-guide.md#브라우저-developer-demo)

## Phase 5.7. 한국어 자연어 정보 추출 개선

- [x] 지정 문장의 실제 모델 실패 재현, 선행연구 조사, 원문 기반 논항·절 설계 ([Phase 5.7 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-7-evaluation.md))
- [x] 사용 관계, 복합 명칭, 조직 계층, 논항 생략과 같은 문장 안의 지시 표현 검증 및 세 차례 독립 검토 ([ADR-016](decisions.md#adr-016-격조사와-명사구에-근거한-한국어-논항-해석))
- [x] 개발 5건과 독립 평가 12건의 실제 Ollama 전후 비교. 독립 개체·속성·관계 F1 각각 66.7%, 100%, 78.3% ([실측 및 한계](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-7-evaluation.md#실제-모델-전후-결과))
- [x] pytest 기본 420개, 실제 Ollama 통합 4개, Ruff 린트·포맷 검사 및 `git diff --check` 통과. Chrome Developer Demo의 4B 결과에서 개체 4개, 방향 관계 3개, 지시 표현과 선행사 근거를 확인했다.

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

### 후속 구현과 검증

- [ ] Phase 6.5. 누적 그래프 및 제한된 증분 결합 후보 탐색
- [ ] Phase 6.6. 규칙 추론 및 선택적 로컬 LLM 가설 생성, 근거 DAG 검증
- [ ] Phase 6.7. 기관 정책에 따른 위험 및 권고 등급 평가와 흐름 통제 연동
- [ ] Phase 6.8. Developer Demo 다중 입력 및 그래프 시각화 검토
- [ ] Phase 6.9. 고정된 독립 합성 사례로 탐지 성능과 안전 경계를 검증하고 로컬 Ollama 비용과 임계값 실측

## Current Task

Phase 6.4의 입력 간 개체 식별, 충돌 처리 및 링크 철회를 구현하고 독립 재검토와 회귀 검증을 마쳤다. 다음 단계는 Phase 6.5 누적 그래프와 제한된 증분 탐색이다. [식별 명세](phase-6-entity-resolution.md) · [알고리즘 설계](aggregation-design.md)

## 병행 작업: 관리자 DB와 대시보드

- [x] PostgreSQL JSONB/SQLite 감사 테이블 6개, Alembic 마이그레이션과 내부 수집·조회 API.
- [x] 요청별 원본/마스킹 분석, 판정, 실제 전송 이벤트 연결과 멱등 입력, 범위별 confirmed/uncertain 조회.
- [x] React 관리자 현황·검색·필터·요청 상세·원문 근거·정확한 JSON 다운로드.
- [x] SQLite/PostgreSQL 58개 테스트, 기존 Proxy B의 실제 HTTP 6개 시나리오를 양쪽 DB에서 검증.
- [x] 독립 검토에서 발견한 UTC 이외 시각 저장과 JavaScript 큰 정수 손실을 수정하고 회귀 검증.
- [x] 영주의 `259261d` 분류기를 연결했다. 정책이 설정된 분석 수집 경로에서 실제 권고 등급을 산출하며,
  외부 분류 결과도 수신한다. 요청 상세에서 원본과 마스킹본 각각의 권고 등급·검토 여부·근거를 확인했다.
- [ ] 실제 정책 엔진·인증 경계의 ID 연계 및 전송 훅, 기존 증거 저장소의 영속 복구·예약 연동.

이 작업은 Phase 6.4 이후 판단 알고리즘의 구현 완료를 의미하지 않는다.
[실행·연동 가이드](admin-dashboard.md) · [검증 기록](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/admin-validation.md)

## Chrome 확장 시연

- [x] MV3 확장에서 일반 프로필의 검사 대상을 선택하고 로컬 데모에만 프록시를 적용한다. 0.1의 기존 사이트 차단 설정은 선택한 입력창 검사 대상으로 이전한다.
- [x] 로컬 시연 채팅에서 원본·마스킹본 분류, 허용·마스킹·차단·보류 결정, 고정 수신 서버의 실제 전달 증빙을 관리자 감사 DB에 연결했다.
- [x] 격리된 Chromium에서 세 서비스 호스트의 로컬 HTTPS 테스트 페이지가 열리는지, 선택한 채팅 입력창의 전송 제어, 해제 후 전송 재개, 로컬 데모의 네 가지 결과와 수신 증빙 두 건을 검증했다.
- [x] 확장 0.3.0에서는 공유 코드 예문을 한 번 보내면 마스킹본으로 자동 치환한다. 지연된 초안 갱신 및 전송 버튼 교체를 재현한 Chromium 테스트에서 수신기가 마스킹본 한 건을 받았고, 앱이 편집을 무시하거나 취소한 사례에서는 수신 건수가 0이었다. 별도의 React 입력창으로도 앱이 실제로 전송한 값을 대조했다.
- [ ] 실제 로그인 세션별 입력창 호환성 검증과 팀 프록시의 최종 정책·전송 이벤트 연결.

[확장 설치와 시연](../../extension/README.md)

실제 사이트 입력창의 판정 요약은 요청 기록에 `크롬 확장` 출처로 표시한다. 화면 입력 원문과 외부 수신 증빙은 이 기록에 포함되지 않는다. 실제 전송 관측은 팀 프록시 연동 항목으로 남는다.
