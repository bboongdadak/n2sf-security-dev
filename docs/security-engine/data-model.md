# Phase 3 공통 데이터 모델 명세

보안 엔진은 개별 LLM 입력 또는 출력의 원문과 구조화된 분석 결과를 이 모델로 주고받는다. 분류 등급, 정보 결합 정책, 흐름 통제 및 추출 절차는 각 후속 단계에서 정의한다.

## 설계 근거

- 하나의 `Statement`에 주어, 술어, 목적어를 담는다. 목적어가 개체인 관계와 목적어가 값인 속성을 같은 구조로 표현한다. 독립적으로 수집된 주장은 동일한 삼항 구조를 가지더라도 각자의 근거와 상태를 유지한다. [W3C RDF 1.1 Concepts](https://www.w3.org/TR/rdf11-concepts/#section-triples)
- 추출된 주장은 원문 위치를 가리키고 추론된 주장은 사용한 선행 주장을 가리킨다. 모델이 검증하는 것은 근거의 구조와 연결이며, 주장의 사실 여부는 별도의 평가에 맡긴다. [W3C PROV-DM](https://www.w3.org/TR/prov-dm/#term-Derivation)
- 원문 위치는 시작을 포함하고 끝을 제외하는 구간이다. 프로젝트의 좌표 기준은 정규화 이전 Python 문자열의 유니코드 코드 포인트다. [W3C Web Annotation](https://www.w3.org/TR/annotation-model/#text-position-selector), [Python 3.12 문자열](https://docs.python.org/3.12/library/stdtypes.html#text-sequence-type-str)
- 개체 언급은 입력의 문자 위치에 연결한다. 같은 표면 문자열의 여러 언급은 서로 다른 근거로 보존하고 여러 언급을 하나의 개체로 연결할 수 있다. [Presidio RecognizerResult](https://github.com/microsoft/presidio/blob/main/presidio-analyzer/presidio_analyzer/recognizer_result.py), [GLiNER 문자 위치 매핑](https://github.com/urchade/GLiNER/blob/main/gliner/model.py)

## 공통 규약

- 데이터 클래스는 Pydantic v2 `BaseSchema`를 상속한다. 설정은 `extra="forbid"`, `strict=True`, `frozen=True`, `revalidate_instances="always"`, `allow_inf_nan=False`, `hide_input_in_errors=True`로 통일한다. 복수 값은 순서가 있는 불변 `tuple`로 보관한다. [Pydantic ConfigDict](https://docs.pydantic.dev/latest/api/config/#pydantic.config.ConfigDict)
- 표의 **필수** 필드는 일반 모델 검증 시 제공해야 한다. 모든 문자열 필드는 서로게이트 코드 포인트(`U+D800`–`U+DFFF`) 없이 UTF-8로 인코딩할 수 있어야 한다. `NonBlankStr`은 이 조건을 충족하며 최소 한 글자이고 `value == value.strip()`인 엄격한 `str`을 나타내는 내부 타입이다. 유효한 원문과 문자열 리터럴은 값 그대로 보존한다.
- `UUID` 필드는 서버가 부여한 레코드 ID 또는 그 ID에 대한 참조다. Python에서는 `UUID` 인스턴스를 입력하고 JSON에서는 UUID 문자열을 입력한다. `StrEnum`은 Python에서 열거형 멤버, JSON에서 표에 명시한 값으로 검증한다. 일반 문자열, 정수, 불리언 타입 간의 암묵 변환은 검증 오류로 처리한다. [Pydantic Strict Mode](https://docs.pydantic.dev/latest/concepts/strict_mode/)
- Python 호출은 생성자 또는 `model_validate()`를 사용하며, JSON 호출은 `model_validate_json()`을 사용한다. `model_dump(mode="json")`과 `model_dump_json()`은 UUID·열거형을 문자열로, 튜플을 배열로 내보낸다. JSON 직렬화와 재검증은 같은 모델을 복원한다. 신뢰 경계에서는 `model_construct()`나 검증을 생략하는 `model_copy(update=...)`로 입력을 구성하는 대신 일반 검증 진입점을 사용한다.
- 서버는 요청·입력·분석 레코드 ID를 발급한다. 호출자·기관·세션·전송 대상은 검증된 인증·세션·라우팅 문맥에서 설정하고, 관측 시각은 서버 시계에서 가져온다. 모델 검증은 필드 형식과 참조 무결성을 확인한다. 인증, 권한 또는 ID의 실제 발급자는 서버의 신뢰 경계에서 확인한다.
- `InputData.text`, `InputContext`의 호출자·기관·세션·전송 대상·관측 시각, `Identifier`의 모든 필드, `LiteralValue.value` 및 원문에서 파생될 수 있는 자유 문자열(`entity_type`, `predicate`)은 모델 `repr`에서 숨긴다. 사용자 정의 검증 오류에는 원문이나 처리 전 입력을 보간하지 않은 고정 문구를 사용한다. `hide_input_in_errors`는 오류 문자열에서 입력 값 표현을 생략하지만 Pydantic 기본 오류의 위치나 메시지에는 알 수 없는 필드 이름, 잘못된 판별자 값 등이 표시될 수 있다. 구조화 오류에는 입력과 오류 문맥이 들어갈 수 있고 모델 덤프에는 본문과 분석 내용이 들어갈 수 있다. 일반 로그에는 허용된 상태·오류 코드만 기록한다. 모델 덤프, 오류 문자열 전체, 구조화 오류 전체는 일반 로그에 전달하지 않는다. [Pydantic ValidationError](https://docs.pydantic.dev/latest/api/pydantic_core/#pydantic_core.ValidationError)

## 열거형

| Python 타입 | 멤버와 JSON 값 | 의미 |
| --- | --- | --- |
| `InputDirection` | `INPUT="input"`, `OUTPUT="output"` | 분석 대상의 LLM 기준 방향 |
| `StatementPolarity` | `POSITIVE="positive"`, `NEGATIVE="negative"` | 주장 내용의 긍정·부정 |
| `StatementCertainty` | `CERTAIN="certain"`, `UNCERTAIN="uncertain"`, `UNKNOWN="unknown"` | 해당 주장에 표현된 확실성 |
| `StatementOrigin` | `EXTRACTED="extracted"`, `INFERRED="inferred"` | 직접 추출 또는 선행 주장으로부터 추론 |
| `LiteralDatatype` | `STRING="string"`, `INTEGER="integer"`, `FLOAT="float"`, `BOOLEAN="boolean"` | 리터럴의 스칼라 타입 |
| `AnalysisStatus` | `SUCCESS="success"`, `PARTIAL="partial"`, `FAILED="failed"` | 분석 실행 결과 |
| `AnalysisIssueCode` | `INCOMPLETE="incomplete"`, `INVALID_DATA="invalid_data"`, `PROCESSING_ERROR="processing_error"` | 일부 처리 미완료, 분석 데이터 검증 실패, 처리 단계 오류 |

## 요청과 원문

| 모델 | 필드 | Python 타입 | 기본값 | 의미와 검증 |
| --- | --- | --- | --- | --- |
| `InputContext` | `request_id` | `UUID` | 필수 | 서버의 요청 ID |
| | `direction` | `InputDirection` | 필수 | 해당 텍스트의 방향 |
| | `principal_id` | `NonBlankStr \| None` | `None` | 인증 문맥에서 받은 호출자의 불투명 식별자. 인증 정보가 없으면 `None` |
| | `organization_id` | `NonBlankStr \| None` | `None` | 인증 문맥으로 확인한 기관의 불투명 식별자 |
| | `session_id` | `NonBlankStr \| None` | `None` | 서버가 확인한 세션의 불투명 식별자 |
| | `destination_id` | `NonBlankStr \| None` | `None` | 서버가 확인한 전송 예정 외부 LLM 경로의 불투명 식별자 |
| | `received_at` | `datetime \| None` | `None` | 서버가 해당 입력 또는 출력 스냅샷을 관측한 시각 |
| `InputData` | `input_id` | `UUID` | 필수 | 특정 원문 스냅샷의 ID. 동일 요청에 여러 스냅샷이 있을 수 있음 |
| | `context` | `InputContext` | 필수 | 해당 텍스트의 요청 문맥 |
| | `text` | `str` | 필수 | 정규화 이전 입력 또는 출력. 공백과 빈 문자열을 보존 |
| `SourceSpan` | `input_id` | `UUID` | 필수 | 위치가 속한 스냅샷 |
| | `start` | `int` | 필수 | 0 이상인 시작 위치 |
| | `end` | `int` | 필수 | `start < end <= 2**63 - 1`인 끝 위치 |

기관·세션·전송 대상·관측 시각은 기존 문맥에서 생략할 수 있다. JSON의 `null`과 Python의 `None`은 미확인 값으로 처리하며, 모델 덤프에서 이 네 필드의 미확인 값은 생략한다. 기관·세션이 미확인인 입력을 전역, 공용 또는 기본 범위로 합치지 않는다. `destination_id`는 라우팅 문맥의 예정 대상이며 실제 전송 여부는 별도의 이력에서 확인한다.

`received_at`의 Python 값은 시간대가 있는 `datetime`을 사용한다. JSON 입력은 `YYYY-MM-DDTHH:MM:SS[.소수](Z|±HH:MM)` 형식의 문자열을 사용한다. 소수부는 생략하거나 1~6자리, 오프셋의 시는 00~23, 분은 00~59로 제한한다. 시간대 미지정 값, epoch 값, 유효하지 않은 날짜 및 UTC 변환 시 Python 날짜 범위를 벗어나는 값은 검증 오류로 처리한다. 유효한 시각은 동일한 순간을 나타내는 UTC 시각으로 정규화하고 JSON에서 `Z`를 붙여 직렬화한다.

`SourceSpan` 단독 검증에서 `0 <= start < end <= 2**63 - 1`을 확인한다. 고정 상한은 지원 Python의 문자열 인덱스 범위와 JSON 왕복을 고려한 값이다. `AnalysisResult`는 별도로 `span.input_id == input.input_id` 및 `end <= len(input.text)`를 확인한다. 원문 표면형은 검증된 구간의 `input.text[start:end]`로 구한다.

## 언급, 개체, 주장

| 모델 | 필드 | Python 타입 | 기본값 | 의미와 검증 |
| --- | --- | --- | --- | --- |
| `Identifier` | `namespace` | `NonBlankStr` | 필수 | 업무 식별자 체계. 예를 들어 `project-code` |
| | `value` | `NonBlankStr` | 필수 | 그 체계에서 추출되거나 부여된 값 |
| | `issuer` | `NonBlankStr \| None` | `None` | 해당 업무 식별자의 발급 범위를 나타내는 불투명 식별자 |
| `EntityMention` | `mention_id` | `UUID` | 필수 | 원문 언급 레코드 ID |
| | `entity_type` | `NonBlankStr` | 필수 | 언급에 부여된 개체 유형 |
| | `source_span` | `SourceSpan` | 필수 | 언급의 원문 위치 |
| `Entity` | `entity_id` | `UUID` | 필수 | 분석 결과 안에서 참조되는 개체 ID |
| | `entity_type` | `NonBlankStr` | 필수 | 개체에 부여된 유형 |
| | `mention_ids` | `tuple[UUID, ...]` | `()` | 이 개체에 연결된 고유 언급 ID |
| | `identifiers` | `tuple[Identifier, ...]` | `()` | 개체에 연결된 업무 식별자. 같은 `(issuer, namespace, value)` 조합은 한 번만 허용 |
| `EntityReference` | `kind` | `Literal["entity"]` | `"entity"` | 주어 참조 및 목적어의 개체 판별자 |
| | `entity_id` | `UUID` | 필수 | 대상 개체 ID |
| `LiteralValue` | `kind` | `Literal["literal"]` | `"literal"` | 목적어의 리터럴 판별자 |
| | `datatype` | `LiteralDatatype` | 필수 | 스칼라 타입 선언 |
| | `value` | `str \| int \| float \| bool` | 필수 | 선언 타입과 일치하는 값 |
| `Statement` | `statement_id` | `UUID` | 필수 | 주장 레코드 ID |
| | `subject` | `EntityReference` | 필수 | 주어 개체 |
| | `predicate` | `NonBlankStr` | 필수 | 관계 또는 속성 이름 |
| | `object` | `EntityReference \| LiteralValue` | 필수 | `kind`로 구분되는 목적어 |
| | `polarity` | `StatementPolarity` | 필수 | 주장 내용의 긍정 또는 부정 |
| | `certainty` | `StatementCertainty` | 필수 | 내용의 확실성. 값이 불명확하면 `UNKNOWN`을 명시 |
| | `is_hypothetical` | `bool` | 필수 | 가정으로 표현된 주장인지 여부 |
| | `origin` | `StatementOrigin` | 필수 | 근거 유형 |
| | `source_spans` | `tuple[SourceSpan, ...]` | `()` | 추출의 직접 근거. 동일 스냅샷의 같은 구간 중복 금지 |
| | `derived_from` | `tuple[UUID, ...]` | `()` | 추론의 선행 주장 ID. 중복 및 자기 자신 참조 금지 |

- `Identifier.issuer`를 생략하거나 `None`으로 주면 발급 범위가 미확인된 값으로 보관하고 덤프에서 그 키를 생략한다. 이 값에는 전역 범위나 현재 입력의 기관을 대입하지 않는다. 두 식별자 모두 발급 범위가 미확인일 때는 기존과 같이 `(namespace, value)`가 같으면 한 개체 내에서 중복으로 처리한다. 원문이나 LLM이 제시한 발급자 문자열은 진위 확인 또는 동일 개체 판정의 근거로 단독 사용하지 않는다.
- `Entity`는 여러 언급을 연결할 수 있다. 확인되지 않은 언급은 독립적으로 보존할 수 있고, 추론으로 생긴 개체는 언급 없이 보존할 수 있다. 유형 이름 일치나 업무 식별자 일치로 개체를 자동 병합하지 않는다.
- `Statement.object`는 판별 합집합이다. Python 모델 인스턴스를 목적어로 받으며, Python 딕셔너리 또는 JSON 객체를 목적어로 전달할 때는 `kind`가 필수다. `subject` 및 단독 모델 검증에서는 표의 기본 판별자를 사용할 수 있다.
- `LiteralValue.datatype`은 `str`, `int`, `float`, `bool`의 타입과 각각 일치해야 한다. Python에서 `bool`은 불리언, `int`는 정수, 유한한 `float`는 실수로 구분한다. 정수 리터럴 `n`은 JSON 왕복이 가능한 범위인 `-10**4300 < n < 10**4300`으로 제한한다. JSON 숫자 `1`은 정수, `1.0`이나 `1e0`은 실수로 읽는다. `null`, 배열, 객체, NaN, 무한대 및 `datatype`과 다른 값은 검증 오류로 처리한다.
- `EXTRACTED` 주장은 `source_spans`가 한 개 이상이며 `derived_from`은 비어 있다. `INFERRED` 주장은 `derived_from`이 한 개 이상이며 `source_spans`는 비어 있다. 극성, 확실성, 가정 여부는 근거 유형과 독립적으로 기록한다.

## 분석 실행 결과

| 모델 | 필드 | Python 타입 | 기본값 | 의미와 검증 |
| --- | --- | --- | --- | --- |
| `AnalysisMetadata` | `analysis_id` | `UUID` | 필수 | 서버가 부여한 분석 실행 ID |
| | `analyzer` | `NonBlankStr` | 필수 | 서버가 설정한 분석기 이름 |
| | `analyzer_version` | `NonBlankStr \| None` | `None` | 알려진 경우 분석기의 버전 |
| `AnalysisResult` | `schema_version` | `Literal["1.0"]` | `"1.0"` | 결과 구조의 버전. 명시한 값은 정확히 문자열 `"1.0"`이어야 함 |
| | `input` | `InputData` | 필수 | 이 결과가 분석한 단일 원문 스냅샷 |
| | `metadata` | `AnalysisMetadata` | 필수 | 분석 실행 정보 |
| | `status` | `AnalysisStatus` | 필수 | 실행 결과 상태 |
| | `issues` | `tuple[AnalysisIssueCode, ...]` | `()` | 중복 없는 정형 오류 코드. 원본 오류 메시지 대신 사용 |
| | `mentions` | `tuple[EntityMention, ...]` | `()` | 해당 입력에서 분석한 언급 |
| | `entities` | `tuple[Entity, ...]` | `()` | 해당 분석 결과의 개체 |
| | `statements` | `tuple[Statement, ...]` | `()` | 해당 분석 결과의 주장 |

버전 키가 없는 기존 Python·JSON 결과는 `"1.0"`으로 읽는다. 기본 직렬화에는 최상위 `schema_version`을 포함한다. 미지 필드를 거부하는 갱신 전 판독기로 새 결과를 읽을 때는 새 키에서 검증 오류가 발생할 수 있다.

| 상태 | `issues` | `mentions`, `entities`, `statements` |
| --- | --- | --- |
| `SUCCESS` | 비어 있음 | 빈 결과 허용 |
| `PARTIAL` | 한 개 이상 | 하나 이상의 분석 산출물이 존재하며 전체 참조 검증을 통과함 |
| `FAILED` | 한 개 이상 | 세 컬렉션 모두 비어 있음 |

`AnalysisResult` 검증은 다음 조건을 확인한다.

1. 언급, 개체, 주장의 ID는 각 컬렉션 안에서 유일하다. ID 조회와 비교는 해당 타입별 컬렉션에 한정한다.
2. 모든 언급과 추출 주장의 원문 위치가 결과의 스냅샷에 속하고 범위 안에 있다.
3. `Entity.mention_ids`는 현재 결과의 언급을 가리킨다. 하나의 언급은 최대 한 개체에 연결된다.
4. 주장 주어와 개체형 목적어는 현재 결과의 개체를 가리킨다.
5. 추론의 선행 주장 ID는 현재 결과의 주장을 가리킨다. 입력에서 주장의 배열 순서와 무관하게 검증하며, 적어도 하나의 추출 근거로 이어지는 비순환 그래프만 허용한다. 그래프 검증은 Python 호출 스택에 의존하지 않는 순회로 수행한다.

후속 소비자는 산출물의 개수와 별도로 `status`를 확인한다.

- `SUCCESS`는 분석 실행의 완료를 나타낸다. 흐름 통제는 완료된 결과와 정책을 바탕으로 허용 여부를 별도로 결정한다.
- `PARTIAL`의 산출물은 전체 참조 검증을 통과한 범위에서 위험 신호를 보존하거나 강화하는 데 사용할 수 있다. 소비자는 누락 또는 미처리 범위를 안전·허용·위험 하향의 근거로 사용하지 않는다.
- `FAILED`의 정형 오류 코드는 진단과 재시도 판단에 사용한다. 이 상태에서 완료된 분석이나 무위험을 추론할 수 없다.
- `PARTIAL` 또는 `FAILED`로 필수 검사가 완료되지 않았다면 정책에 따라 보류하거나 차단한다. 정책이 허용하는 재시도 또는 독립 재평가를 통해 검사 공백을 해소한 뒤에만 허용 여부를 평가한다. 이 정책의 집행은 흐름 통제 엔진의 책임이다.

## 후속 단계의 설계 범위

- Phase 5에서는 내부 LLM 원시 응답의 취급 경계를 검증된 공통 분석 결과와 분리한다. 추출한 원문 근거가 실제 스냅샷과 대응하는지 검증하고 개체 유형 및 술어 등 자유 어휘를 공통 어휘로 정규화한다.
- Phase 6.3의 `EvidenceReference`는 확인된 수신 범위, 시도, 실제 전달 입력, 분석 및 직접 추출 주장 ID를 연결하는 별도 모델이다. 저장소는 실제 확인 전송 기록과 정확한 원문 위치를 조회한다. `AnalysisResult`와 입력 내부의 파생 참조는 기존 계약을 따른다. [증거 저장소 명세](phase-6-evidence-store.md)

## 모듈과 검증 순서

1. `base.py`에 공통 설정과 내부 문자열 제약을 정의한다.
2. `enums.py`에 문자열 열거형을 정의한다.
3. `context.py`에 `InputContext`, `InputData`, `SourceSpan`을 정의한다.
4. `information.py`에 `Identifier`, `EntityMention`, `Entity`, `EntityReference`, `LiteralValue`, `Statement`를 정의한다.
5. `analysis.py`에 `AnalysisMetadata`, `AnalysisResult`와 교차 검증을 정의한다.
6. `security_engine.core.models`가 문서에 명시된 모델 12개와 열거형 7개를 공개한다. `__all__`에 해당 이름을 명시한다. 각 모듈은 앞 단계의 모듈에만 의존한다.

단위 테스트는 합성 원문을 사용한다. 정상 입력과 출력, 원문 공백 보존, 한글·결합 문자·이모지 및 원문 끝 경계, 개체형·리터럴형 목적어, 부정·불확실·가정 주장, 순서가 뒤바뀐 추론 사슬과 세 분석 상태를 검사한다. 잘못된 범위와 스냅샷, 필수 필드 누락, 알 수 없는 필드, 잘못된 타입과 판별자, 비유한 숫자, 중복 ID, 누락된 참조, 언급 중복 연결, 추론 자체 참조와 순환, 상태와 산출물 불일치, 중첩 모델 재검증을 각각 검사한다.

공개 가져오기와 불변 컬렉션을 검사한다. 원문, 자유 문자열, 문자열 리터럴에 서로게이트 코드 포인트를 넣으면 검증에 실패하고 유효한 유니코드 문자열은 JSON 왕복 후 그대로 유지되는지 확인한다. 정수 리터럴은 양쪽 허용 경계인 `±(10**4300 - 1)`의 왕복과 `±10**4300`의 검증 실패를 확인한다. 단독 원문 위치는 끝 위치 `2**63 - 1`의 JSON 왕복과 상한을 넘는 입력의 검증 실패를 확인하고, 결과에 포함된 위치는 실제 원문 범위 위반을 별도로 검사한다. 유효한 모델의 `repr`과 사용자 정의 검증 오류가 발생한 `str(ValidationError)`에서 합성 민감 입력 값이 숨겨지는지 각각 확인한다.

기존 결과의 버전 키 생략 및 새 결과의 버전 필드 출력, 명시적 미지원 버전 거부, 확장 문맥과 발급 범위의 JSON 왕복 및 `repr` 노출 방지를 확인한다. 유효한 오프셋의 UTC 변환과 시간대 미지정, 형식 불일치 및 UTC 변환 범위 위반을 검사한다.
