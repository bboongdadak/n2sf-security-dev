# N2SF 보안 엔진 아키텍처

## 프로젝트 목표

N2SF의 C/S/O 보안등급 체계를 기반으로 외부 LLM에
전달되는 정보의 위험을 분석하고 통제한다.

초기 범위는 일반적인 LLM 입력 및 출력이며,
AI 에이전트의 도구 실행 통제는 제외한다.

## 보안 엔진

### Classification

개별 입력 및 정보의 보안등급을 평가한다.

### Aggregation

현재 정보와 기존 정보 간의 결합 가능성을 분석한다.
정보 결합으로 새롭게 추론되는 정보와 위험 상승을 탐지한다.

등급 조합만으로 보안등급을 자동 상향하지 않는다.
정보의 내용, 관계 및 침해 영향을 고려한다.

### Flow Control

등급 분류 및 정보 결합 결과를 이용하여
정책에 따른 허용, 마스킹, 차단 여부를 판단한다.

부분 성공의 검증된 산출물은 위험 판단에 활용할 수 있다.
부분 성공·실패로 필수 검사가 끝나지 않으면 정책에 따라 보류하거나 차단한다.
흐름 통제는 정책이 허용하는 재시도 또는 독립 재평가로 검사 공백을 해소한 뒤 허용 여부를 평가한다.

## 공통 모듈

- models: 엔진 간 공통 데이터 구조
- extraction: 개체, 속성, 관계 및 원문 근거 추출
- normalization: 값과 표현의 정규화
- entity resolution: 동일 대상 식별
- llm: 내부 LLM 호출 및 응답 검증

공통 모듈은 개별 엔진의 정책 판단을 수행하지 않는다.

## 공통 데이터 모델

RDF의 Triple 표현 방식과 PROV의 출처 추적 개념을 참고한다.
해당 표준 전체를 구현하는 것은 아니다.

- BaseSchema
- InputContext
- InputData
- SourceSpan
- Identifier
- EntityMention
- Entity
- EntityReference
- LiteralValue
- Statement
- AnalysisMetadata
- AnalysisResult

EntityMention과 Entity를 분리하고 관계와 속성을 Statement 구조로 표현한다.

원문 위치는 정규화 이전 Python 문자열 인덱스를 사용하며
종료 위치를 포함하지 않는다.

주장의 긍정·부정, 확실성, 가정 여부, 추출 및 추론 출처를
구분할 수 있도록 설계한다.

추출된 주장을 검증된 사실로 간주하지 않는다.
서버는 레코드 ID를 발급하고 검증된 기관·세션·예정 전송 대상과 관측 시각을 InputContext에 설정한다.
Identifier는 업무 식별자의 발급 범위를 표현한다.
AnalysisResult는 분석 성공, 부분 성공, 실패 상태와 구조 버전을 담는다.

세부 필드와 검증 조건은 공통 데이터 모델 명세에 따른다. [공통 데이터 모델 명세](data-model.md)

Phase 5의 `InformationAnalyzer`는 입력 하나를 독립 규칙과 내부 LLM으로 분석한다. 구조 검증을 통과한 원시 응답은 원문 인용과 한국어 주장 상태를 추가로 확인한 뒤 기존 `AnalysisResult`로 변환한다. 같은 분석 결과를 등급 분류와 정보 결합에 공급할 수 있다. [공통 정보 분석 명세](extraction.md)
Phase 6에서는 입력 간 EvidenceReference와 정보 누적 범위를 정의하고, 실제 외부 전송을 추적하는 이력을 설계한다.

Phase 6.6.1의 `RuleInferenceEngine`은 정보 결합 엔진 안에서 확인 이력, 현재 입력, 두 자료의 결합에 선언적 규칙을 각기 적용한다. 결론, 확정·잠재·기각 상태, 신규성, 원본과 동일성에 결속된 증명 DAG를 추출 결과와 별도로 반환한다. 저장소 토큰과 대기 페이로드, 발급 증거의 변경은 이전 결과를 무효화한다. [규칙 추론 설계](phase-6-rule-inference-design.md)

Phase 6.6.2의 `HybridInferenceEngine`은 제한된 교차 입력 후보와 관련 반증의 원문 발췌를 내부 LLM에 전달한다. LLM의 구조화 제안을 해당 호출이 발급한 근거와 대조하고, 등록 술어는 독립적으로 계산한 규칙 증명에 연결한다. 새로운 의미 후보는 잠재 상태로 보존한다. 검사 공백과 토큰 사용량은 기존 규칙 결과와 함께 반환한다. [의미 추론 설계](phase-6-semantic-inference-design.md)

Phase 6.7.2의 `RiskEngine`은 원 발급 하이브리드 추론과 승인 정책·분류 스냅샷을 결속한다. 정확한 전송 발생에 대한 증명·수신 접근·조인 키·영향 증빙을 대조하고, 제39조의2 제4항 두 사유의 조건과 정확한 대상별 등급 권고를 반환한다. 검증된 예상 노출과 관측 노출, 필수 검사 공백 및 결과 소비에 필요한 최신성 의존성을 기록한다. [위험 평가 구현 명세](phase-6-risk-assessment-implementation.md)

## 내부 LLM

Phase 4에서는 로컬 Ollama와 Qwen3 계열 모델을 사용한다. 엔진은 공통 비동기 인터페이스로 구조화 출력을 요청한다. 서버 주소, 모델명, 전송 방식은 Ollama 어댑터에 모아 둔다. 어댑터는 HTTP 호출 전에 요청 본문이 128 KiB 이하인지 확인한다. 응답은 생성 완료와 구조를 검증하며 중첩 모델을 포함해 정의되지 않은 필드를 거부한다. 검증을 통과하면 모델 출력과 실행 메타데이터를 반환한다. 원문 근거와 의미를 검증하고 분석 완료를 판단하는 책임은 Phase 5에 있다. [공통 LLM 모듈 명세](llm.md)

## 연구 참고 자료

- RDF: https://www.w3.org/TR/rdf11-concepts/
- PROV: https://www.w3.org/TR/prov-dm/
- Presidio: https://github.com/data-privacy-stack/presidio
- GLiNER: https://github.com/urchade/GLiNER
- MultiAgentPrivacy: https://github.com/Vaidehi99/MultiAgentPrivacy
- Ollama: https://github.com/ollama/ollama

위 자료는 구현 참고 후보이며, 적용 전 원문 및 코드를 확인한다.
