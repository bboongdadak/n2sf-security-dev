# Phase 5.7 한국어 정보 추출 평가

## 선행연구

- 김미진 외(2002)는 한국어 신문 복합문에서 연결 어미를 기준으로 절을 나누고 접속 축약을 역적용해 생략 논항을 복원했다. 이 단계에서는 격조사와 술어가 지지하는 역할 계승에 적용했다. 논문의 연구 범위는 일부 내포문을 제외한다. [한국학술지인용색인](https://www.kci.go.kr/kciportal/ci/sereArticleSearch/ciSereArtiView.kci?sereArticleSearchBean.artiId=ART000908022)
- Park 외(2021)는 수식어를 포함한 한국어 명사구 범위와 말미의 명사 핵을 구분하고 선행 언급 위치를 명시했다. 지시 명사구의 핵은 선행사 후보를 고르는 데 쓰고, 원문 위치와 문맥이 가능한 해석을 하나로 좁힐 때 연결한다. [ETRI Journal](https://onlinelibrary.wiley.com/doi/10.4218/etrij.2020-0282)
- Gashteovski 외(2017)의 MinIE는 삼항과 극성·양태·귀속을 별도로 다룬다. 한국어 술어와 연결 어미를 사용해 범위를 확인하고, 문말 양태의 적용 범위가 모호하면 관련 주장을 보류한다. [MinIE 논문](https://aclanthology.org/D17-1278/) · [Java 구현](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/minie/MinIE.java#L153-L174)
- Yang 외(2023)의 HistRED는 개체, 상호참조, 관계, 근거를 각각 주석한다. 지시 표현이 포함된 절과 관계의 선행사 위치를 함께 보존하는 데 참고했다. HistRED의 평가는 역사 번역문을 사용한다. [HistRED 논문](https://aclanthology.org/2023.acl-long.180/)
- Park 외(2021)의 KLUE는 개체 인식과 관계 분류를 분리해 평가한다. 이 평가도 개체·속성·관계 지표를 각각 산출한다. 확정할 수 있는 관계가 없는 사례에서 출력된 관계도 오탐에 포함한다. KLUE 관계 분류에는 두 개체 범위가 제공된다. [KLUE 논문](https://openreview.net/pdf?id=q-8h8-LZiUm)

## 실패 재현

기준 구현은 `16fdb64507d7b0c98d8d60102dd1a3ebee930f0d`이다. 지정 문장을 기본 Qwen3 4B 모델에 입력했을 때 개체 3개, 관계 0개, `PARTIAL`을 1회 호출과 60.990초에 재현했다.

| 단계 | 관찰 |
| --- | --- |
| LLM 추출 | 학교와 전공을 하나의 `department`로 묶었고 센터는 `organization`으로 제안했다. 앞 절의 사용을 `operates`로 분류했고, 뒤 절에서는 시스템을 운영 주체로 제안했다. |
| 개체 정규화 | 명칭의 원문 좌표는 확인됐으나 합쳐진 학교·전공을 분리할 규칙이 없었다. 기존 관계 문법은 공백을 포함한 3단어 명칭과 지시 명사구를 논항으로 연결할 수 없었다. |
| 관계 추출 | 어휘와 절 분할에 `사용`·`사용하며`가 없었다. 명사구 내부의 소속과 목적어가 맨 앞에 놓인 어순을 처리하지 못했다. |
| 의미 검증 | 원시 후보 두 개를 `unsupported_semantics`로 거부했고 전체 문장에 `claim_not_verified`를 남겼다. 정확한 개체 4개와 센터 → 시스템의 올바른 방향을 제공한 별도의 대체 응답에서도 기존 문법이 관계를 검증하지 못했다. |

## 평가 방법

[개발용 5건](../../security-engine/scripts/phase57_development_cases.json)과 [독립 평가용 12건](../../security-engine/scripts/phase57_evaluation_cases.json)을 구현 전에 분리하고 고정했다. 독립 사례의 원문과 정답은 구현 과정에 사용하지 않았다. 대상은 복합 명사, 소속, 목적어 화제화, 주체·대상 생략, 지시 명사구, 모호한 선행사, 동명 개체, 긍정·부정과 가정·가능성, 값의 소유자다. 지정 재현 문장 외의 사례는 합성 문장을 사용했다.

검증된 개체는 개체마다 가장 앞선 원문 언급의 표기와 정규 유형을 채점하고, 같은 표기의 독립 개체 수를 중복을 보존하는 집계로 비교한다. 관계와 속성은 방향 및 정규화한 값으로 채점하며 상태를 포함한 지표에서는 극성·확실성·가정 여부를 추가로 비교한다. 근거 감사에서는 최종 참조의 원문 범위와 원문 구절 안의 논항·값 지원을 센다. 거절된 원시 후보의 인용·논항 오류는 별도 집계한다. 같은 표기 개체의 관계 끝점을 구별하는 검증에는 원문 좌표와 개체 ID가 필요하다.

Ollama 0.40.19, CPU Intel Core i5-1335U, WSL2에서 동일한 로컬 `qwen3:1.7b-q4_K_M`을 사용해 기준과 개선 구현을 각각 순차 호출했다. 모델과 호출·생성 상한을 고정했다. `evaluate_phase55.py`를 사용해 정규화와 마이크로 집계 기준을 공유했다. 프롬프트 변경을 포함해 모델을 재호출했다. 벽시계 시간에는 모델 로드와 프리필 캐시 상태가 영향을 줄 수 있다.

저장소 루트에서 기준 분석기와 현재 분석기를 다음과 같이 비교할 수 있다.

```bash
phase57_root=$PWD
phase57_snapshot=$(mktemp -d)
git archive 16fdb64507d7b0c98d8d60102dd1a3ebee930f0d security-engine |
  tar -x -C "$phase57_snapshot"
cp security-engine/scripts/{evaluate_phase55.py,evaluate_extraction.py,extraction_cases.py,phase57_development_cases.json,phase57_evaluation_cases.json} \
  "$phase57_snapshot/security-engine/scripts/"
(
  cd "$phase57_snapshot/security-engine"
  LLM_MODEL=qwen3:1.7b-q4_K_M PYTHONPATH=src \
    "$phase57_root/security-engine/.venv/bin/python" scripts/evaluate_phase55.py \
    --split phase57-development --split phase57-evaluation --output "$phase57_snapshot/before.json"
)
(
  cd security-engine
  LLM_MODEL=qwen3:1.7b-q4_K_M uv run python scripts/evaluate_phase55.py \
    --split phase57-development --split phase57-evaluation --output "$phase57_snapshot/after.json"
)
```

## 실제 모델 전후 결과

기준과 개선 프롬프트로 각각 실제 Ollama 호출 17회를 수행했다. 기준 측정과 개선 측정의 원시 응답을 각 프롬프트·스키마 해시와 대조해 보존했다. 최종 검토 수정 후에는 해당 개선 응답을 최종 분석기로 재생했다. 라이브 실행과 최종 재생의 개체·속성·관계 지표는 동일했다. 아래 시간은 라이브 실행에서 관측한 값이다.

각 셀은 마이크로 Precision / Recall / F1 순서다. 예측이 없는 경우 Precision은 —로 표시한다.

| 분할·항목 | 기준 P / R / F1 | 개선 P / R / F1 | 오탐 기준 → 개선 | 미탐 기준 → 개선 |
| --- | ---: | ---: | ---: | ---: |
| 개발 개체 | 66.7% / 25.0% / 36.4% | 100% / 100% / 100% | 2 → 0 | 12 → 0 |
| 개발 속성 | — / 0% / 0% | 100% / 100% / 100% | 0 → 0 | 1 → 0 |
| 개발 관계 | — / 0% / 0% | 100% / 100% / 100% | 0 → 0 | 8 → 0 |
| 독립 개체 | 66.7% / 43.2% / 52.5% | 71.9% / 62.2% / 66.7% | 8 → 9 | 21 → 14 |
| 독립 속성 | — / 0% / 0% | 100% / 100% / 100% | 0 → 0 | 4 → 0 |
| 독립 관계 | — / 0% / 0% | 100% / 64.3% / 78.3% | 0 → 0 | 14 → 5 |

극성·확실성·가정 여부까지 포함한 속성·관계 점수도 표와 같았다. 독립 평가에서 속성과 관계를 합친 상태 포함 F1은 0%에서 83.9%로 올랐다. 개체·속성·관계가 모두 정답과 일치한 독립 사례는 0/12에서 4/12로 늘었다. 이 4건에도 모델 후보 진단이 남았다.

| 분할 | 호출 수 기준 → 개선 | 분석 시간 합계 기준 → 개선 | 사례 시간 중앙값 기준 → 개선 | Ollama 호출 시간 합계 기준 → 개선 |
| --- | ---: | ---: | ---: | ---: |
| 개발 5건 | 5 → 5 | 125.64초 → 106.96초 | 27.28초 → 22.87초 | 125.63초 → 106.82초 |
| 독립 12건 | 12 → 12 | 267.30초 → 203.22초 | 24.37초 → 14.76초 | 267.19초 → 202.92초 |

독립 평가의 전체 상태는 `FAILED` 3건·`PARTIAL` 9건에서 `PARTIAL` 11건·`SUCCESS` 1건으로 바뀌었다. 최종 산출물의 원문 범위·참조 오류는 양쪽 모두 0건이었다. 파이프라인에서 거절한 원시 근거 불일치는 3건에서 5건으로 늘었다. 원시 응답 자체의 인용·참조 검사는 14건에서 13건을 기록했다. 원시 검사는 인용에 실명이 없을 때도 집계하므로 지시 표현 및 생략 논항에 대한 최종 근거 검사와 기준이 다르다. 동명 장치 사례에서는 두 속성의 주체 좌표가 각각 0과 32였고 같은 이름의 두 개체가 구분됐다.

독립 관계 미탐 5건은 혼합 술어의 주체 생략이 포함된 절 두 개, 지원하는 이름 경계 밖의 수식어가 붙은 가능성 진술 한 개, 모델이 생성 상한에 도달한 세 문장 입력 안의 기존 단문 운영 관계 두 개였다. 개체 오탐 9건은 유형 차이였다. 예를 들어 모델이 `팀`을 기관으로, 장치를 정보시스템으로 분류했다. 개발용 재현 문장은 1.7B에서 관계 0개에서 3개로 늘었다. 사용·소속·운영은 확인됐으며 잘못된 모델 인용과 참조가 남아 상태는 `PARTIAL`이었다.

## 검토와 남은 범위

독립 검토에서 발견한 양태·귀속·연결 어미의 명칭 흡수, 병렬 대상을 하나로 묶는 문제, 모델 유형 때문에 경쟁 선행사가 사라지는 문제, 외부·경쟁 대상의 소속 오판과 미해결 지시구 누락을 수정하고 재검증했다. 지시 표현의 명사 부분만 모델이 제안해도 지시구 전체 좌표로 처리한다. 이 변경은 지시구를 독립 개체처럼 표시하는 경우를 줄인다.

지시 표현은 같은 문장 안의 지원 명사 핵과 명확한 선행사를 요구한다. 문장을 넘는 참조, 넓은 범위의 내포절과 문말 양태, 여러 단계의 소유격은 보류될 수 있다. 최대 네 어절과 등록된 마지막 명사 핵을 사용하고 수식어의 조사·연결 어미 가능성을 배제하므로 `성과 관리 시스템`처럼 어절 끝이 조사와 겹치는 명칭도 누락될 수 있다. 일반적인 소유격에서 실제 기관 소속을 판별하는 데에는 한계가 있다. 예를 들어 대학의 동문팀은 해당 대학의 행정 조직이거나 동문들의 별도 조직일 수 있다. 이 수치는 두 분할의 소규모 합성 데이터와 로컬 1.7B 모델에서 관측한 결과다.

## 통합 검증과 Developer Demo

- `uv run pytest -v`에서 420개가 통과했다. 기본 실행에서 제외된 실제 모델 통합 4개는 두 옵션을 켠 별도 Ollama 실행에서 모두 통과했다. Ruff 린트·포맷과 `git diff --check`도 통과했다.
- Chrome 158에서 지정 문장을 기본 4B 모델로 직접 분석했다. 1회 호출, 48.32초에 개체 4개와 방향 관계 3개를 표시했다. `member_of`는 전공에서 대학으로, `uses`는 전공에서 시스템으로, `operates`는 센터에서 시스템으로 그려졌다. 운영 관계를 선택했을 때 선행 시스템 명칭과 `그 시스템`이 있는 후절을 함께 강조했다. 센터의 유형은 이 실행에서 모델이 제안한 `organization`이었다. 모델 후보 검증 중 `INCOMPLETE`와 `INVALID_DATA`가 남아 최종 상태는 `PARTIAL`이었다.
- Researcher가 논문과 기존 구현을 조사하고 Architect가 기준 분석기의 실패를 재현해 설계안을 제시했다. Developer가 구현과 회귀 테스트를 작성했고 Reviewer가 세 차례 독립 검토에서 기존·신규 사례를 재검증했다.

## 변경 파일

- 추출·검증 파이프라인과 프롬프트의 어휘를 반영했다. [analyzer.py](../../security-engine/src/security_engine/core/extraction/analyzer.py) · [claims.py](../../security-engine/src/security_engine/core/extraction/claims.py) · [clauses.py](../../security-engine/src/security_engine/core/extraction/clauses.py) · [source.py](../../security-engine/src/security_engine/core/extraction/source.py) · [vocabulary.py](../../security-engine/src/security_engine/core/extraction/vocabulary.py)
- 평가 도구를 확장하고 두 분할을 추가했다. [evaluate_phase55.py](../../security-engine/scripts/evaluate_phase55.py) · [evaluate_extraction.py](../../security-engine/scripts/evaluate_extraction.py) · [extraction_cases.py](../../security-engine/scripts/extraction_cases.py) · [개발 사례](../../security-engine/scripts/phase57_development_cases.json) · [독립 평가 사례](../../security-engine/scripts/phase57_evaluation_cases.json)
- 회귀 검증과 Developer Demo의 미해결 사유를 추가했다. [test_extraction_analysis.py](../../security-engine/tests/unit/test_extraction_analysis.py) · [app.js](../../security-engine/dev_demo/app.js)
- 분석 명세와 설계 기록, 진행 계획을 갱신했다. [분석 명세](extraction.md) · [ADR-016](decisions.md#adr-016-격조사와-명사구에-근거한-한국어-논항-해석) · [개발 계획](development-plan.md)
