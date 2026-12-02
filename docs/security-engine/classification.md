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

### 통합 응답에 연결

팀 통합 응답 초안의 `classification.original_grade`에는 `recommended_grade`를
연결한다. 결합 위험까지 고려한 `classification.effective_grade`는 통합 단계에서
계산한다. 미분류와 재검토 상태의 전달 형식은 연동 담당자와 합의한다.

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
