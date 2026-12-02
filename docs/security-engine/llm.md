# Phase 4 공통 LLM 모듈

`security_engine.core.llm`의 `LLMClient`는 `await generate(request, response_model)`과 `await aclose()`를 제공한다. `LLMRequest.messages`에는 `LLMMessage`의 튜플을 담고, 호출자는 작업에 필요한 필드를 선언한 Pydantic 응답 모델을 지정한다. `LLMResponse.output`에는 그 모델로 검증한 출력이, `metadata`에는 모델명과 실행 시간 및 토큰 수가 담긴다.

출력 모델 필드에는 LLM이 생성한 값이 들어간다. 구조 검증으로 확인하는 것은 JSON 표현과 타입·필드 제약이다. `AnalysisResult`를 생성하려면 Phase 5에서 원문 근거와 값의 의미, 필수 분석 완료 여부를 별도로 검증해야 한다. [공통 데이터 모델](data-model.md#분석-실행-결과)

## Ollama 어댑터

`OllamaClient` 인스턴스 하나를 이벤트 루프에서 재사용하고, 사용을 마치면 `async with` 또는 `aclose()`로 연결을 닫는다. 한 인스턴스에서 한 번에 한 요청을 처리한다. 다른 프로세스나 별도로 생성한 클라이언트의 추론은 이 인스턴스가 제어할 수 없다.

```python
from typing import Literal

from pydantic import BaseModel, ConfigDict

from security_engine.core.llm import LLMMessage, LLMRequest, OllamaClient


class SmokeOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]


async def generate_smoke_output():
    request = LLMRequest(
        messages=(LLMMessage(role="user", content='{"status":"ok"}를 반환해.'),)
    )
    async with OllamaClient() as client:
        return await client.generate(request, SmokeOutput)
```

어댑터는 먼저 `GET /api/version`으로 Ollama `0.40.19`인지 확인한다. `POST /api/chat`에는 검증된 모델명에 `:local`을 붙여 보낸다. 이 버전의 서버는 모델 조회 결과가 클라우드 별칭이면 프롬프트를 전달하기 전에 요청을 거부한다. 클라이언트는 `127.0.0.1`과 `[::1]`의 HTTP 루트 주소만 허용하며 환경 프록시와 리디렉션을 비활성화한다. 요청에는 텍스트와 생성 설정만 포함하고, 응답에서 도구 호출이 발견되면 실패로 처리한다. 이 경계는 신뢰할 수 있는 로컬 Ollama 서비스의 동작에 의존한다. [Ollama 0.40.19 모델 참조 규격](https://github.com/ollama/ollama/blob/v0.40.19/internal/modelref/modelref.go#L93-L110) · [Ollama 0.40.19 Chat 처리기](https://github.com/ollama/ollama/blob/v0.40.19/server/routes.go#L2880-L2943)

요청 본문은 모델명, 메시지, `format`의 Pydantic JSON Schema, 생성 옵션을 포함한 최종 UTF-8 JSON 바이트로 측정한다. 최대 128 KiB(131,072바이트)를 허용한다. 상한을 초과한 요청은 버전 확인을 포함한 HTTP 호출 전에 거부하며, 전체 마감 이내에는 `LLMRequestError`를 반환한다. 본문 크기 상한과 모델의 컨텍스트 4096토큰 및 생성 한도 512토큰은 별도로 적용된다. 본문 크기 검사를 통과해도 모델 컨텍스트를 초과할 수 있다. 요청은 스트리밍과 추론 텍스트 출력을 끄고 CPU 추론(`num_gpu=0`)을 지정한다. 입력 잘라내기와 컨텍스트 이동을 각각 `truncate=false`, `shift=false`로 끈다. [Ollama Chat API](https://docs.ollama.com/api/chat) · [Ollama 구조화 출력](https://docs.ollama.com/capabilities/structured-outputs)

어댑터는 압축하지 않은 최대 1 MiB의 응답을 읽고 `done=true`와 `done_reason=stop`을 확인한다. JSON 중복 키와 비유한 수를 거부한 뒤 Pydantic의 엄격한 JSON 검증에 `extra="forbid"`를 적용한다. 루트와 중첩 응답 모델 모두에서 모델 필드로 선언되지 않은 키는 `LLMResponseError`의 `schema` 단계 오류가 된다. `dict[str, T]`처럼 명시적으로 선언한 매핑의 키는 해당 필드의 값으로 검증한다. Ollama에 전달하는 생성 스키마에도 추가 필드 금지를 표시하려면 각 응답 모델과 중첩 모델에 `ConfigDict(extra="forbid")`를 선언한다. 호출자 정의 검증기는 미정의 키를 지우거나 필드 검증을 우회하지 않아야 한다. [Pydantic JSON 모델 검증](https://docs.pydantic.dev/latest/api/base_model/#pydantic.BaseModel.model_validate_json)

`elapsed_seconds`는 호출자가 관측한 경과 시간이다. 서버가 보고하는 시간의 단위는 나노초이며, 생략된 시간·토큰 값은 미확인으로 취급한다. 응답의 로컬 모델, 종료 봉투, 역할, 도구 사용 경계와 메타데이터 타입이 확인되면 후속 JSON·스키마 오류 또는 `done=true`인 생성 중단의 예외에도 `metadata`를 보존한다. 오류에는 생성 텍스트와 검증 오류 원문을 포함하지 않는다. 추출기는 호출자 전용 모델로 루트와 배열의 형태를 검증한 뒤 각 후보를 기존 스키마에 대조한다. [정보 분석 명세](extraction.md#원시-추출-분할-및-독립-후보)

## 환경변수와 타임아웃

| 환경변수 | 기본값 | 적용 범위 |
| --- | --- | --- |
| `LLM_PROVIDER` | `ollama` | 허용하는 공급자 |
| `LLM_BASE_URL` | `http://127.0.0.1:11434` | 루프백 서버 주소 |
| `LLM_MODEL` | `qwen3:4b-instruct-2507-q4_K_M` | 로컬에 설치된 모델 이름과 태그 |
| `LLM_CONNECT_TIMEOUT_SECONDS` | `3` | 연결 작업당 제한 |
| `LLM_READ_TIMEOUT_SECONDS` | `100` | 응답 읽기 작업당 제한 |
| `LLM_TIMEOUT_SECONDS` | `120` | 동시 요청 대기, 버전 확인, 추론과 검증을 포함한 전체 제한 |

`OllamaSettings.from_env()`와 설정 인자 없이 생성한 `OllamaClient()`는 프로세스 환경변수를 읽는다. `.env` 파일은 자동으로 로딩하지 않는다. Bash에서 `export LLM_BASE_URL=http://127.0.0.1:11434`를 실행하면 같은 셸에서 시작하는 프로그램에 값이 전달된다. 한 번의 실행에만 적용하려면 아래 통합 테스트 예시처럼 실행 명령 앞에 `이름=값`을 지정한다. [환경변수 예시 파일](../../security-engine/.env.example)

사전 평가에서 4B의 적재 후 중앙값은 23.88초, 최장 시간은 44.44초, 최초 요청은 32.46초였다. 기본값에는 콜드 로딩과 컨텍스트 4096토큰 사용 시의 여유를 포함했다. 모든 제한은 유한하고, 오류가 발생하면 자동 재시도 없이 호출자에게 반환한다. [사전 성능 평가](llm-evaluation.md#cpu-지연과-메모리) · [HTTPX 타임아웃](https://www.python-httpx.org/advanced/timeouts/)

전체 마감은 대기와 네트워크 I/O를 취소한다. 동기식 요청 준비나 응답 검증 중 마감이 지나면 해당 단계가 끝난 뒤 전체 타임아웃을 우선 보고한다. 출력 스키마와 사용자 정의 검증기는 호출자가 관리하는 코드이므로 제한된 시간에 종료되어야 한다.

## 오류와 로그

공개 예외의 공통 부모는 `LLMError`다. `LLMConfigurationError`는 설정과 미지원 서버 버전을, `LLMRequestError`는 잘못된 요청, 본문 크기 초과, 스키마 준비 실패를 나타낸다. `LLMHTTPError.status_code`로 HTTP 상태를 확인할 수 있다. `LLMConnectionError`와 `LLMTransportError`는 각각 연결과 전송 실패를 나타낸다. `LLMTimeoutError.stage`는 시간이 초과된 작업을, `LLMResponseError.stage`는 실패한 응답 검증 단계(`envelope`, `json`, `schema`)를 표시한다. 생성 중단은 `LLMGenerationInterruptedError`로 보고한다.

어댑터의 `LLMError`는 고정 문구와 정형 정보만 사용한다. 요청 메시지와 출력은 객체의 문자열 표현에서 숨긴다. 모델 덤프, 원문, 호출자가 직접 모델을 생성할 때 받은 Pydantic 검증 오류는 입력이나 출력 내용을 포함할 수 있으므로 일반 로그에서 제외한다. Ollama 요청 디버그 기록과 개발용 HTTP 추적은 별도의 기록 경로이므로 민감한 입력 처리 환경에서는 비활성 상태로 관리해야 한다. [Ollama 요청 디버그 기록](https://github.com/ollama/ollama/blob/v0.40.19/server/inference_request_log.go#L31-L51)

## 검증

기본 pytest 실행에서는 `httpx.MockTransport` 단위 테스트가 실제 Ollama 없이 동작한다. 통합 테스트는 기존 로컬 서버와 모델을 사용해 합성 입력으로 실행한다.

```bash
cd security-engine
N2SF_RUN_OLLAMA_INTEGRATION=1 uv run pytest -v tests/integration
N2SF_RUN_OLLAMA_INTEGRATION=1 LLM_MODEL=qwen3:1.7b-q4_K_M uv run pytest -v tests/integration
```
