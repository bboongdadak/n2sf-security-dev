# Phase 5 정보 추출 선행연구

논문의 방법·평가 절과 공개 저장소의 구현을 대조했다. **논문 실측**은 저자가 보고한 조건에서의 결과다. **비용 추정**은 실행 구조와 의존성을 근거로 한 판단이다. 아래 프로젝트를 한국어 공공기관 합성 문서에서 새로 실행한 CPU 비교 수치는 없다.

## LangExtract

Google이 기술적 배경으로 연결한 의료 주석 논문의 부록 A는 생성 출력의 파싱과 원문 재매핑을 설명한다. LangExtract 저장소는 별도 소프트웨어로 인용한다. 구현의 `chunking.py`는 분할에 대응하는 원문 문자 구간을 관리하고, `resolver.py`는 대소문자를 접은 토큰 정렬을 사용하며 설정에 따라 부분·유사 일치도 처리한다. 이 구조를 참고해 Phase 5에서는 원문을 분할할 때 시작 위치를 유지하고, 원문 문자열의 정확한 일치와 유일성을 검사한 뒤 강조 표시한다. 일치하는 문자열이 여러 곳에 나오면 명시적 위치나 추가 인용으로 등장 위치를 검증할 수 있을 때만 근거로 채택한다. [Google의 연구 배경 설명](https://developers.googleblog.com/en/introducing-langextract-a-gemini-powered-information-extraction-library/) · [의료 주석 연구 부록 A](https://arxiv.org/html/2312.02296) · [저장소 인용 안내](https://github.com/google/langextract#how-to-cite) · [분할 구현](https://github.com/google/langextract/blob/main/langextract/chunking.py) · [원문 정렬 구현](https://github.com/google/langextract/blob/main/langextract/resolver.py)

Unicode 토크나이저는 원문 좌표를 유지한다. 한국어 업무 명칭 뒤의 조사, 띄어쓰기 변이, 동명이칭, 관계 의미의 검증에는 별도의 근거 규칙이 필요하다. **비용 추정.** 로컬 실행의 주요 비용은 분할 구간별 모델 추론이며, 반복 추출은 모델 호출량을 늘린다. 논문의 지연 측정은 PaLM 2와 TPU 8×8 환경이므로 Qwen3 CPU 지연을 산정하는 데 사용할 수 없다. 정규식·Unicode 정렬 토큰은 모델 컨텍스트 예산을 계산하는 모델 토큰과 별개다. [토크나이저 구현](https://github.com/google/langextract/blob/main/langextract/core/tokenizer.py) · [의료 주석 연구 부록 B의 추론 시간](https://arxiv.org/html/2312.02296) · [LangExtract 실행 방식](https://github.com/google/langextract#why-langextract)

## GLiNER

양방향 Transformer가 텍스트와 개체 라벨을 인코딩하고 후보 구간과 라벨의 대응 점수를 계산한다. `model.py`는 단어 구간을 원문 시작·끝 위치로 변환하고 그 위치에서 텍스트를 잘라 결과에 넣는다. Phase 5에는 공통 개체 유형을 명시하고 분류 결과마다 근거 위치를 유지하는 방식을 적용한다. 개체 라벨은 이후 등급 평가의 입력 항목이다. [NAACL 2024 논문 §2](https://aclanthology.org/2024.naacl-long.300.pdf#page=2) · [원문 좌표 변환 구현](https://github.com/urchade/GLiNER/blob/main/gliner/model.py#L2609-L2645)

**논문 실측.** MultiCONER의 한국어 평가 점수는 GLiNER-En 20.5, GLiNER-Multi 28.7, 한국어 학습 세트를 사용한 지도 기준선 55.8이었다. 현재 저장소는 한국어 형태소 분석기 `python-mecab-ko`를 선택 의존성으로 선언한다. 공공기관 문서의 복합 명칭, 내부 약칭 및 식별자에 대한 정확도는 별도 검증이 필요하다. **비용 추정.** 원 논문의 양방향 인코더는 순차 토큰 생성을 생략하지만 모델 가중치와 별도 런타임이 필요하다. 검토한 원 논문에서 절대 CPU 지연 수치는 확인되지 않았다. [한국어 평가 표 3](https://aclanthology.org/2024.naacl-long.300.pdf#page=6) · [패키지 의존성](https://github.com/urchade/GLiNER/blob/main/pyproject.toml#L34-L59)

## GLiREL

상위 단계가 주는 개체 구간을 사용해 방향이 있는 개체 쌍에 관계 라벨을 부여한다. 한 번의 순전파에서 여러 개체 쌍과 라벨을 점수화한다. `predict_relations`의 결과에는 주어·목적어 구간과 라벨, 점수가 있고 spaCy 통합은 라벨별 주어·목적어 유형을 제한할 수 있다. Phase 5에서는 인용 안에서 양쪽 대상이 가리키는 언급과 방향을 확인한다. 논문도 벤치마크에 두 개체가 함께 나타나지만 관계 근거가 부족한 사례를 보고한다. [NAACL 2025 논문 §3·§7](https://aclanthology.org/2025.naacl-long.418.pdf) · [관계 예측 구현](https://github.com/jackboyla/GLiREL/blob/main/glirel/model.py#L440-L546) · [라벨 제약 예시](https://github.com/jackboyla/GLiREL#constrain-labels)

**논문 실측.** 467M 파라미터 모델은 배치 32, 미지 라벨 10개에서 CPU로 Wiki-ZSL 4.63문장/초, FewRel 4.93문장/초를 처리했다. 개체 구간이 주어진 조건의 처리량이며 개체 탐지 비용은 별도로 발생한다. 학습에 영어 FineWeb 표본을 사용했고 한국어 관계 방향이나 업무 술어에 관한 수치는 제시되지 않았다. 라벨과 본문을 함께 인코딩해 512토큰 한도를 공유하고, 라벨 수와 순서가 결과에 영향을 줄 수 있다. [학습 데이터 §3.6, CPU 평가 §5.1과 표 3, 한계 §7](https://aclanthology.org/2025.naacl-long.418.pdf)

## MinIE

ClausIE가 의존 구문에서 술어와 논항을 얻으면 MinIE가 극성, 양태, 인용 주체와 수량을 별도 정보로 보존한다. `MinIE.java`는 극성·양태를 주석한 뒤 구절을 줄이며, 주석 구현은 사전과 구문 규칙을 사용한다. Phase 5에서는 술어, 극성, 확실성, 가정 여부, 원문 전체 근거를 별도 값으로 보존한다. 복합 부정, 인용 주체, 조건문의 범위를 확인할 수 없으면 보수적으로 보류한다. [EMNLP 2017 논문 §5](https://aclanthology.org/D17-1278.pdf#page=4) · [삼항 추출 구현](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/minie/MinIE.java#L153-L175) · [극성·양태 주석 구현](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/minie/MinIE.java#L960-L990)

기본 파이프라인은 영어 Stanford CoreNLP 모델을 명시한다. 한국어의 조사, 서술어 활용, 부정의 범위와 가정 표현에는 새 규칙과 검증 자료가 필요하다. **비용 추정.** Java 런타임과 형태·품사·의존 구문 분석 비용이 발생한다. 검토한 논문은 추출 품질을 평가하며 절대 CPU 지연 수치는 확인되지 않았다. [영어 분석기 설정](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/utils/coreNLP/CoreNLPUtils.java#L34-L48) · [논문 평가 §6](https://aclanthology.org/D17-1278.pdf#page=7)

## BIPIA

논문은 외부 콘텐츠와 실행할 지시 사이의 경계를 표시하고, 외부 콘텐츠를 데이터로 처리하라는 지시를 별도로 제공하는 방어를 평가했다. 공개 방어 구현의 `process_fn`은 문맥의 경계를 구성하고 시스템·사용자 메시지를 조립한다. 실행 코드는 클린 평가 분기를 두고 지시 알림 적용 여부를 설정으로 전달한다. Phase 5에서는 고정 시스템 지시와 문서 데이터를 분리하고, 모델 외부의 독립 검사 결과를 분석 상태에 반영한다. 동일 사실을 담은 정상·대조 문서에서 구조 준수 외에 근거 오류와 추출 누락도 비교한다. [KDD 2025 논문 §6–7](https://arxiv.org/html/2312.14197v4#S6) · [방어 메시지 구성](https://github.com/microsoft/BIPIA/blob/main/defense/black_box/few_shot.py#L237-L259) · [클린 평가와 방어 설정](https://github.com/microsoft/BIPIA/blob/main/defense/black_box/few_shot.py#L289-L317)

논문의 방어 실험은 다른 모델과 과제를 사용하며 한국어 Qwen3 업무 추출의 탐지율이나 CPU 지연을 제공하지 않는다. **비용 추정.** 경계 표현과 추가 안내는 입력 토큰 비용을 더한다. 정해진 문자열 규칙으로 수행하는 독립 검사는 별도 추론 호출 없이 실행할 수 있다. 인용문이나 정책 문서를 탐지하는 오탐과 한국어 표현 변이를 놓치는 미탐이 가능하다. [논문 실험 및 절제 연구 §7](https://arxiv.org/html/2312.14197v4#S7)

## 적용 방향

기존 로컬 LLM의 구조화 출력을 후보로 받고, Python 문자열 좌표와 독립 규칙으로 근거 및 지원하는 의미 범위를 확인한다. 정규식은 명시적으로 패턴을 정의할 수 있는 값의 후보를 독립적으로 보존한다. 개체 탐지와 관계 검증을 분리해 근거 없는 연결을 막고, 정규화 표현과 원문을 함께 추적한다. 순차 LLM 호출 횟수, 구간별 상태, 시간, 토큰은 Phase 5 평가에서 계측한다.
