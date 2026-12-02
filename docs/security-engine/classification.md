# 보안등급 분류

분류 엔진은 현재 입력의 `AnalysisResult`와 해당 기관의 분류 정책을 받아
C/S/O 권장 등급, 분류 근거, 재검토 여부를 반환한다. 기존
`InformationAnalyzer`의 결과를 사용하므로 분류 단계에서 추가 모델 호출은 없다.

국가 사이버보안 기본지침 제39조의2는 기관의 업무기능별 업무정보를 기밀·민감·공개로
분류하도록 규정한다. 동봉된 데모 정책은 합성 사례의 동작을 확인하는 예시다.
실제 적용 시에는 기관이 채택한 업무별 기준을 정책으로 제공한다.
[국가 사이버보안 기본지침](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=58)

## 판정 순서

1. 서버가 설정한 `InputContext.organization_id`를 정책의 기관 ID와 비교한다.
   누락되거나 다르면 미분류로 반환하고 재검토를 요청한다.
2. 정책에 등록된 술어·주체 유형과 근거가 검증된 긍정·확정·비가정 추출 결과를 대조한다.
   설정된 원문 탐지 규칙은 별도로 검사한다. 여러 보호 규칙에 해당하면 C, S 순으로
   권장 등급을 결정하고 일치한 근거를 반환한다.
3. 보호 규칙에 해당하지 않고 분석이 성공했으며 입력 전체가 승인된 문구와 정확히 일치할 때
   O를 반환한다. 근거가 없으면 등급은 `null`이고 재검토가 필요하다.
4. 부분 성공 또는 실패는 재검토가 필요하다. 확보된 보호 근거는 결과에 남긴다.

근거는 규칙 ID와 원문 위치 또는 주장 ID로 참조한다. 결과에 원문과 추출값을 넣지 않는다.
권장 등급과 재검토 여부는 후속 정책 판단에 전달한다.

## 업무별 정책 검증

N2SF 가이드라인 표 2-8은 식별된 기관의 업무에 등급 기준을 적용하도록 안내한다.
실제 정책은 관련 법령, 기관의 비공개 지정 여부, 공개 시 영향을 근거로 작성한다.
[N2SF 보안 가이드라인 1.0, 표 2-8](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250575/download.do#page=42)

| 업무 유형 | 합성 정책에서 확인하는 사례 | 기대 판정 |
| --- | --- | --- |
| 자격증명 보호 | 가상 개인키 헤더 패턴 | C |
| 정보시스템 운영 | 가상 정보시스템의 IP 주소 | S |
| 예산 관리 | 가상 사업의 예산 | S. 부분 분석이면 재검토 표시 |
| 기관 공지 | 분석이 성공하고 승인 문구 전체가 일치 | O |
| 승인 범위 확인 | 승인 문구에 승인되지 않은 문장을 추가 | 미분류와 재검토 |
| 보호 정보 혼합 | 승인 문구에 가상 개인키 헤더를 추가 | C |

위 등급은 `prototype.json`에 설정한 시연 기준이다. 실제 기관에서 같은 유형의 정보가
공개됐는지 판단하려면 공개 승인 여부, 대상 업무, 적용 범위를 확인해야 한다.
업무별 새 규칙을 추가할 때는 같은 유형이라도 승인 범위가 다른 합성 사례를 함께 검증한다.

```bash
uv run --python 3.12 pytest -q tests/unit/test_classification.py
```

### 예산 검토자료와 공개 공지

합성 사례에서는 내부 검토자료와 공개 승인된 예산 공지에서 모두 `project`의
`budget`이 추출된다. 현재 시연 정책에서는 승인 목록에 공지 원문을 등록해도
예산 보호 규칙이 우선해 두 사례 모두 S로 판정된다.

| 합성 입력 | 현재 판정 |
| --- | --- |
| 내부 예산 검토자료 | S |
| 승인 문구와 완전히 일치하는 예산 공지 | S |
| 승인 문구에 다른 문장이나 가상 개인키 헤더를 추가 | 예산 근거가 있으면 S, 개인키 헤더가 있으면 C |
| 부분 분석으로 예산 근거만 확보 | S와 재검토 표시 |

공개 승인된 예산 공지를 O로 분류하는 정책을 도입하려면 기관이 관리하는 승인 증빙을
대상 업무, 정확한 원문, 정책 버전, 유효기간 또는 철회 상태와 연결해야 한다.
승인이 적용되는 예산 규칙의 범위와 다른 보호 근거의 우선순위는
[예산 공개 승인 설계](decisions.md#adr-026-예산-공개-승인과-보호-규칙의-적용-범위)에 정리했다.

## 연결 방법

### 입력 문장으로 실행

로컬 Ollama를 실행한 뒤 `security-engine/`에서 다음 명령을 실행한다.
프롬프트에 합성 문장을 입력하고 Enter를 누르면 `ClassificationResult` JSON이 출력된다.

```bash
uv run --python 3.12 python scripts/classify_text.py
```

터미널에서 권장 등급과 근거를 평문으로 보려면 `--format text`를 사용한다.
다른 프로그램에 결과를 전달할 때는 `--format json`을 사용하거나 옵션을 생략한다.

```bash
uv run --python 3.12 python scripts/classify_text.py --format text
```

기본 정책은 `policies/classification/prototype.json`이다. 스크립트는 기존
`InformationAnalyzer`가 추출한 개체와 주장, 원문 근거를 분류 엔진에 전달한다.
모델 분석이 불완전하면 결과 JSON의 `analysis_status`와 `review_required`로 확인한다.
공개 승인 규칙만 확인하려면 `scripts/check_public_approvals.py`를 실행한다.
합성 분석 결과로 기존 분류 엔진과 정책을 검사한다.

#### 실제 모델로 합성 입력 검증

로컬 Ollama를 실행한 뒤 `security-engine/`에서 실행한다.

```bash
uv run --python 3.12 python scripts/check_live_classification.py
```

시연 정책으로 예산·시스템 IP, 부정·가정·불확실한 예산, 승인 공지와 변형 문장,
가상 개인키 헤더가 섞인 입력까지 확인한다. 사례별로 판정 등급, 분석 상태와 재검토 여부를
표시하고, 적용된 규칙과 실패한 사례의 분석 이슈를 함께 보여준다. 실제 등급이 기대값과
다르면 기대 등급도 표시한다. 판정이나 재검토 여부가 기대와 다르거나 분석이 실패하면
명령은 실패 상태를 반환한다. 분석 처리 오류도 실패로 집계한다.

Ollama 0.40.19의 Qwen3 4B로 실행한 결과, 8건 중 7건이 기대 등급과 일치했다.
가상 정보시스템 IP는 기대 등급 S에 대해 `partial`과 미분류가 나왔다. 분석기는
IP 주소 값만 확보했고 정보시스템에 연결된 `ip_address` 주장을 확인하지 못했다.
진단에는 `missing_reference`와 `claim_not_verified`가 기록됐다.
부정·가정·불확실한 예산은 미분류와 재검토로 처리됐다. 이 결과는 해당 입력이 S로
확정되지 않았음을 확인한다.

같은 IP 입력을 로컬 Qwen3로 다시 실행했을 때도 분석 상태는 `partial`이었다.
IP 주소 엔티티가 하나 있고 연결된 주장은 없었다. 분류 결과는 미분류와 재검토 필요였고,
사유는 `no_match`와 `analysis_incomplete`였다.

합성 분석 결과를 사용하는 `tests/unit/test_classification.py`에서 다음 두 경우를 검증한다.

| 부분 분석에서 확보한 근거 | 권장 등급 | 재검토 | 적용 규칙 |
| --- | --- | --- | --- |
| IP 주소 엔티티만 있음 | 미분류 | 필요 | 없음 |
| 정보시스템에 연결된 `ip_address` 주장 있음 | S | 필요 | `internal-system-ip` |

두 번째 경우에는 분류 근거가 분석 주장의 ID와 원문 위치를 보존하는지도 검사한다.

### 통합 응답에 연결

팀 통합 응답 초안의 `classification.original_grade`에는 `recommended_grade`를
연결한다. 결합 위험까지 고려한 `classification.effective_grade`는 통합 단계에서
계산한다. 미분류와 재검토 상태의 전달 형식은 연동 담당자와 합의한다.

### 관리자 API와 대시보드

분석과 분류를 별도 프로세스에서 실행할 때는 분석을 먼저 등록한 뒤, **그 분석 객체로
생성한** `ClassificationResult`를 기존 `POST /internal/classifications`에 보낸다.
요청 상세의 `analyses[].classifications`에서 분석별 분류 기록을 조회한다.
API와 화면이 받는 필드는
[관리자 API 명세](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/contracts/admin-api.md#분류기-연동)를
따른다.

| 합성 사례 | 분류 결과에서 확인할 값 |
| --- | --- |
| 전체가 일치하는 공개 승인 문구 | `O`, `success`, 재검토 불필요, 원문 전체 좌표 |
| 부분 분석에서 확인된 사업 예산 | `S`, `partial`, 재검토 필요, 주장 ID와 근거 좌표 |
| 가상 개인키 헤더 | `C`, 원문 패턴 근거 |
| 적용할 분류 규칙이 없는 입력 | `null`, 재검토 필요. 분류 결과 미수신은 빈 배열로 표현 |

관리자 감사 코드의 분석·근거 연결 검사와 대시보드의 분석별 결과 선택·근거 표시 보조
함수에서 네 사례를 확인했다. 다른 입력 ID나 분석 상태, 유효한 주장과 연결되지 않은
근거, 원문 일부만 가리키는 공개 승인, 원문 밖 좌표는 연결 검사에서 거부됐다.

#### 로컬 통합 검증

분류 브랜치 `ba68da6`와 동일한 분류 코드·정책을 포함한 관리자 브랜치 `96d759c`에서
위 네 합성 사례를 로컬 HTTP 서버, 임시 SQLite DB와 Chrome으로 검증했다.

- 분석과 분류를 등록하면 각각 `201`, 동일 분류 재수신은 `200`, 같은 분석·정책·버전에
  다른 결과를 보내면 `409`를 반환했다.
- 네 분류 결과의 조회 응답과 SQLite 저장 내용이 입력 JSON과 일치했고, 중복 없이 네 행이 남았다.
- Chrome 요청 상세의 분석 탭에서 O·S·C·미결정의 권고 등급, 검토 표시와 원문 근거를 확인했다.

이 검증은 합성 입력과 SQLite로 수행했다. PostgreSQL에서의 검증과 흐름 통제의 최종 전송
판단은 각 연동 단계에서 확인한다.

### Python에서 연결

`security-engine/`에서 실행하는 호출 코드의 예시다. `analysis_result`는
기존 `InformationAnalyzer`에서 받은 객체다.

```python
from pathlib import Path

from security_engine.engines.classification import ClassificationPolicy, classify

policy_path = Path("policies/classification/demo.json")
policy = ClassificationPolicy.model_validate_json(policy_path.read_bytes())
result = classify(analysis_result, policy)
```

로컬 시연 스크립트는 데모 정책의 기관 ID인 `synthetic-organization`을 입력에 설정한다.
서비스에서는 서버가 인증된 요청의 기관 ID를 확인한 후, 해당 기관에 배정된 정책을 선택한다.
이 정책의 원문 규칙은 지원되는 개인키 헤더 형식을 신호로 사용한다. 문구가 실제 키인지
확인하거나 모든 민감정보를 탐지하는 범위까지 다루지는 않는다.

다음 단계에서는 기관 기준에 맞는 분류 규칙과 합성 평가 사례를 확장하고,
결과 스키마를 정보흐름 통제 엔진과 연결한다.
