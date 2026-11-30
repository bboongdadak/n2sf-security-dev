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

## 공통 모듈

- models: 엔진 간 공통 데이터 구조
- extraction: 개체, 속성, 관계 및 원문 근거 추출
- normalization: 값과 표현의 정규화
- entity resolution: 동일 대상 식별
- llm: 내부 LLM 호출 및 응답 검증

공통 모듈은 개별 엔진의 정책 판단을 수행하지 않는다.

## 공통 데이터 모델 설계 초안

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

EntityMention과 Entity를 분리한다.
Fact와 Relation은 Statement 구조로 통합하는 방안을 검토한다.

원문 위치는 정규화 이전 Python 문자열 인덱스를 사용하며
종료 위치를 포함하지 않는다.

주장의 긍정·부정, 확실성, 가정 여부, 추출 및 추론 출처를
구분할 수 있도록 설계한다.

추출된 주장을 검증된 사실로 간주하지 않는다.
ID와 인증 관련 메타데이터는 신뢰된 서버에서 생성한다.
분석 성공, 부분 성공, 실패 상태를 구분한다.

세부 필드와 검증 조건은 공통 데이터 모델 설계 단계에서 확정한다.

## 내부 LLM

Ollama와 Qwen3 계열 모델을 초기 후보로 검토한다.
모델과 실행 환경은 성능 평가 후 확정한다.

각 엔진에서 모델을 직접 호출하지 않고 공통 인터페이스를 이용한다.

## 연구 참고 자료

- RDF: https://www.w3.org/TR/rdf11-concepts/
- PROV: https://www.w3.org/TR/prov-dm/
- Presidio: https://github.com/data-privacy-stack/presidio
- GLiNER: https://github.com/urchade/GLiNER
- MultiAgentPrivacy: https://github.com/Vaidehi99/MultiAgentPrivacy
- Ollama: https://github.com/ollama/ollama

위 자료는 구현 참고 후보이며, 적용 전 원문 및 코드를 확인한다.
