# Phase 5 공통 분석 실행 가이드

Python 3.12와 기존 `uv` 환경을 사용한다. 실제 추론은 Phase 4가 지원하는 루프백 Ollama 0.40.19와 로컬에 설치된 모델을 사용한다. 기본 모델은 `qwen3:4b-instruct-2507-q4_K_M`이다. 분할별 호출은 순차로 실행하고 CPU를 사용한다. 모델과 서버 주소는 기존 `OllamaSettings`의 환경변수로 조정할 수 있다. [LLM 환경변수](llm.md#환경변수와-타임아웃)

## 브라우저 Developer Demo

로컬 Ollama를 실행하고 모델을 설치한 환경에서 Developer Demo를 시작한다.

```bash
cd security-engine
uv run python scripts/serve_dev_demo.py
```

같은 컴퓨터의 브라우저에서 Developer Demo를 열고 Qwen3 4B 또는 1.7B를 선택한다. 분석할 원문을 직접 입력한 뒤 **분석 실행**을 누른다. 넓은 화면에서는 입력과 결과가 약 35:65로 배치되고 좁은 화면에서는 결과가 입력 아래에 표시된다. [Developer Demo 열기](http://127.0.0.1:8080/)

실행 중에는 서버가 보낸 실제 단계와 경과 시간을 표시한다. 기본 결과 탭인 **개요**에서 개체·속성·관계 수, 성공·부분 성공·실패 상태, 제외·미해결 기록과 실행 지표를 확인할 수 있다. 진단의 정확한 원문 범위는 분석기가 기록한 경우에 표시된다. 관계 그래프에서는 개체나 방향 관계를 선택해 상세 정보와 원문 근거를 열 수 있다. 확대·축소·화면 맞춤·전체 화면도 지원한다. JSON 탭은 원본 직렬화 문자열의 구문 강조, 검색, 접기와 복사를 지원한다.

한 번에 한 분석을 실행한다. 원문은 UTF-8 기준 16 KiB, HTTP 본문은 100 KiB까지 받으며 전체 분석 마감은 180초다. 입력 한도는 원문이 허용 범위를 초과했을 때 오류로 표시한다. LLM 호출 수에는 Ollama 어댑터에서 중단된 호출 시도도 포함된다. 토큰 수에서 일부 호출의 계측값만 확인되면 확인된 호출 수가 함께 표시된다. 요청 원문과 결과는 서버가 파일에 저장하거나 일반 로그에 기록하지 않는다.

내부 HTTP 통합 검증과 합성 평가 도구에서 원시 구조와 같은 호출의 분석 결과를 비교할 수 있다. 내부 HTTP 비교는 등록된 합성 사례 ID와 원문이 정확하게 일치하고 명시적으로 요청했을 때 구조 검사를 통과한 모델 출력에 한해 제공한다.

## 터미널 및 HTML

저장소에서 다음 예를 실행한다. `--html`에는 존재하지 않는 파일 경로를 지정한다. 파일 생성 시 현재 사용자에게 읽기와 쓰기 권한을 부여한다.

```bash
cd security-engine
uv run python scripts/demo_extraction.py --list-cases
uv run python scripts/demo_extraction.py --case dev-operation --html /tmp/n2sf-operation.html
uv run python scripts/demo_extraction.py --text '새벽별부서는 종이꽃정보시스템을 운영하지 않는다.' \
  --html /tmp/n2sf-custom.html
```

HTML 파일을 브라우저에서 직접 열면 원문 근거, 규칙 후보, 개체와 주장 상태, 관계 그래프, 정규화 값과 위치, 단계별 진단, 토큰, 처리 시간 및 결과 JSON을 볼 수 있다. 합성 사례 보고서에는 구조 검증을 통과한 LLM 응답도 표시한다. 토큰 정보가 없는 호출은 그 값을 미확인으로 표시한다. 터미널은 결과 JSON과 호출 요약을 출력하므로 원문을 포함한다. 시연에는 합성 데이터를 사용한다.

## Python 호출

```python
from uuid import uuid4

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient
from security_engine.core.models import InputContext, InputData, InputDirection


async def analyze_synthetic():
    source = InputData(
        input_id=uuid4(),
        context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
        text="달각부서는 별씨정보시스템을 운영한다.",
    )
    async with OllamaClient() as client:
        return await InformationAnalyzer(client).analyze(source)
```

호출자는 인증 문맥과 입력 ID를 구성하고 클라이언트 수명을 관리한다. `AnalysisResult`의 상태와 오류 코드를 먼저 검사한다. `PARTIAL`의 산출물은 위험 신호를 보존하며 이 상태의 오류와 함께 해석한다. `SUCCESS`는 정의된 분석 절차를 마쳤다는 뜻이다. [상태·오류 명세](extraction.md#완료-상태와-오류)

## 검증과 성능 평가

```bash
uv run pytest -v
uv run ruff check .
uv run ruff format --check .
git diff --check

N2SF_RUN_OLLAMA_INTEGRATION=1 uv run pytest -v tests/integration
N2SF_RUN_DEV_DEMO_INTEGRATION=1 uv run pytest -v tests/integration/test_dev_demo_ollama.py
uv run python scripts/evaluate_extraction.py --split final --output /tmp/n2sf-phase5-final.json
uv run python scripts/evaluate_extraction.py --split legacy --output /tmp/n2sf-phase5-legacy.json
```

`--split development`는 개발용 사례, `--split legacy`는 Phase 4 합성 14개, `--split final`은 별도 공공기관 합성 정답으로 평가한다. `--case`는 여러 번 전달할 수 있다. 실제 모델 통합 실행에는 설치된 로컬 모델과 Ollama 서비스가 필요하다. 기본 pytest 실행은 네트워크 전송을 모사하는 MockTransport로 타임아웃과 일부 실패를 확인한다. [성능 평가](extraction-evaluation.md)

Phase 5.5의 개발용과 별도 평가용 합성 사례는 기존 평가 도구에서 사용한다. 평가 도구는 기존 `final` 사례와 Phase 5.5 사례를 실제 모델로 실행하거나 격리된 합성 응답 기록을 재생할 수 있다. 각 출력에는 새 파일을 지정한다.

```bash
uv run python scripts/evaluate_phase55.py --split phase55-evaluation --output /tmp/n2sf-phase55-live.json
uv run python scripts/evaluate_phase55.py --split phase55-evaluation --replay "$N2SF_PHASE55_SYNTHETIC_RESPONSES" --output /tmp/n2sf-phase55-replay.json
```

`--capture`로 만든 격리된 합성 응답 파일은 요청과 스키마의 해시 및 구조 검증 후 응답을 포함한다. 같은 파일로 전후 파이프라인을 비교하려면 원본 평가 시점의 분석 코드를 별도 스냅샷으로 사용한다. [Phase 5.5 평가](phase-5-5-evaluation.md)
