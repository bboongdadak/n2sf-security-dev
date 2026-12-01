# Phase 6.6.2 의미 추론과 독립 검증 선행연구

2026-12-01 기준으로 논문과 표준의 관련 절, 공개 구현의 지정 함수와 실행 흐름을 읽었다. 연구의 적용 제안은 Phase 6.3의 확인 송신 이력, Phase 6.4의 동일성 판단, Phase 6.5의 출처 보존 그래프, Phase 6.6.1의 독립 규칙 검증을 전제로 한다. 외부 연구 코드의 실행과 논문 수치 재현은 검토 범위 밖이다. [Phase 6 정보 결합 연구](phase-6-research.md) · [확인 이력 명세](phase-6-evidence-store.md) · [그래프 명세](phase-6-knowledge-graph.md) · [규칙 추론 설계](phase-6-rule-inference-design.md)

## 그래프에서 의미 문맥 선별

Sun 등의 Think-on-Graph(ICLR 2024)는 토픽 개체에서 시작해 술어와 이웃 개체를 좁히고, 여러 경로를 근거로 질문의 답을 제안한다. 논문 §3은 폭과 깊이가 제한된 탐색을 설명한다. 공개 구현의 `main_freebase.py`에서 반복마다 술어와 개체를 탐색하고 가지를 줄이는 흐름과, 모델에 경로의 충분성을 물어 종료하는 흐름을 확인했다. ToG 2.0 §3은 선택한 그래프 관계에 맞춰 관련 텍스트를 가져오는 구조를 제안한다. 두 연구의 평가는 지식 질의 응답 과제에 해당한다. [Think-on-Graph 논문](https://arxiv.org/html/2307.07697) · [ICLR 발표 기록](https://proceedings.iclr.cc/paper_files/paper/2024/hash/10a6bdcabbd5a3d36b760daa295f63c1-Abstract-Conference.html) · [ToG 공개 소스](https://github.com/DataArcTech/ToG/blob/main/ToG/main_freebase.py#L32) · [ToG 2.0 논문](https://arxiv.org/html/2407.10805#S3)

Phase 6.6.2에는 관련 후보와 해당 후보를 지지하거나 반박하는 원문을 묶는 원리를 적용할 수 있다. 서버가 이미 계산한 그래프 후보와 동일성 판정을 활용해 소수의 주장과 해당 인용만 선택하고, 정보의 출처가 확인 이력 `H`인지 현재 입력 `C`인지 표시한다. 폭·깊이·문맥과 호출 상한을 서버에서 적용하고, 이 한도로 일부 후보나 반증을 살피지 못한 경우 검사 공백을 기록한다. `UNRESOLVED` 연결의 두 개체와 연결 근거는 각각 보존한다. [Phase 6.5 후보 탐색](phase-6-knowledge-graph.md) · [Phase 6.4 동일성 판정](phase-6-entity-resolution.md)

## 구조 검증, 근거 확인, 규칙 재현

Pan 등의 Logic-LM(Findings of EMNLP 2023)과 Lyu 등의 Faithful Chain-of-Thought Reasoning(IJCNLP-AACL 2023)은 모델의 형식화와 결정적 풀이를 분리한다. Logic-LM §4.2는 생성한 식이 실행 가능한 비율과 실행 가능한 식의 정답률을 따로 측정한다. 공개 `logic_inference.py`에서 데이터셋별 해법 선택, 파싱·실행 성공 판정, 실패 시 대체 답안 호출을 확인했다. 이 접근에서도 모델이 입력을 잘못 형식화하면 해법은 그 식의 결론만 계산한다. Phase 6.6.2는 서버가 검증한 원본 주장과 등록 규칙을 재현의 입력으로 사용한다. 모델의 규칙·사실 정의, 확신도, 반복 응답은 증명 전제로 채택하지 않는다. [Logic-LM 논문](https://aclanthology.org/2023.findings-emnlp.248.pdf#page=7) · [Logic-LM 공개 소스](https://github.com/teacherpeterpan/Logic-LLM/blob/main/models/logic_inference.py#L37) · [Faithful Chain-of-Thought Reasoning 논문](https://aclanthology.org/2023.ijcnlp-main.20.pdf)

Gao 등의 ALCE(EMNLP 2023)는 답 정확도와 함께 인용 묶음이 답을 지지하는 범위와 각 인용의 관련성을 따로 측정한다. 공개 `eval.py`의 `compute_autoais`는 인용 번호가 문서 수를 초과하는지 확인하고, 여러 인용이 함께 함의를 지지하는지 자연어 추론 모델로 평가한다. Thorne 등의 FEVER(NAACL 2018)는 지지, 반박, 증거 부족의 세 주석을 사용하며 지지와 반박을 맞히려면 적절한 근거 문장도 요구한다. 프로젝트에서는 발급 참조의 정확성, 인용 근거의 완전성, 독립 재현된 결론의 정답률을 나눠 측정할 수 있다. 규칙이 재현하지 못하는 의미 결합과 의미적 반박은 출처와 이유를 기록한 잠재 후보다. 알려진 반증과 근거 부족은 서로 다른 진단으로 남긴다. [ALCE 논문 §3.3](https://aclanthology.org/2023.emnlp-main.398.pdf#page=4) · [ALCE 공개 소스](https://github.com/princeton-nlp/ALCE/blob/main/eval.py#L276) · [FEVER 논문 §5.2](https://aclanthology.org/N18-1074.pdf#page=6)

서버가 결합별로 발급한 주장·개체·값·인용 참조를 검증 대상으로 제한하면 모델이 새 논항이나 증거를 추가할 수 없게 된다. 참조는 모델에 제공한 뷰와 후보에 묶고, 원본 주장·출처·구간과 논항 역할을 다시 확인한다. 같은 원문이 반복돼도 독립 근거 수가 늘어나지 않게 한다. 확정은 검증된 등록 규칙 증명을 바탕으로 하며 기존 증명 DAG와 동일성·시간·반증 상태를 따른다. 모델이 제안한 반증이 등록 검사를 통과하지 못하면 기존 규칙 판정은 그대로 유지한다. [규칙 추론의 증명과 비교](phase-6-rule-inference-design.md)

## 정보 결합의 신규성과 관찰 범위

NIST SP 800-188 §4.3.9–11은 직접 식별자가 제거된 자료에서도 연결된 여러 속성이나 다른 공개 자료와의 조합이 재식별 위험을 높일 수 있음을 설명한다. Lee·Park·Son의 다중 대화 연구는 외부 데이터베이스와 자료 결합을 배제한 관찰자 모형에서, 개체별 증거를 보수적으로 채택해 여러 개체의 속성이 섞이는 문제를 줄인다. 해당 연구의 재식별 개시 기준은 논문이 정의한 운영 조건이다. 이 프로젝트의 합성 사례에는 동명 개체, 같은 식별자의 반복, 발급자 차이, 개인정보 연결과 업무정보 연결을 각각 넣을 수 있다. [NIST SP 800-188 §4.3.10–11](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-188.pdf#page=73) · [Lee·Park·Son §3–4](https://www.mdpi.com/2076-3417/16/8/3680#sec3-applsci-16-03680)

Biskup 등의 Controlled Query Evaluation은 관찰자의 기존 지식과 새 답변이 합쳐질 때 생기는 함의를 평가한다. 기존 Phase 6.6.1처럼 `H`, `C`, `H∪C`에서 독립 증거를 확인하며, 결합 뷰에서만 연결된 개체를 단독 뷰의 동일 개체로 간주하지 않는다. 하나의 증명이 양쪽 입력을 썼더라도 단독 뷰에 다른 증명이 있으면 결론의 신규성이 사라진다. 이력 손실, `PARTIAL`, 탐색 중단, 등록되지 않은 의미 결합의 독립 비교 불가를 신규성 불명으로 남길 수 있다. [Controlled Query Evaluation과 뷰 갱신](https://opendl.ifip-tc6.org/db/conf/dbsec/dbsec2009/BiskupSW09.pdf) · [Phase 6.6.1 신규성 연구](phase-6-rule-inference-research.md#database-inference-control과-신규성)

## 비신뢰 원문과 모델 출력 경계

NIST AI 600-1 §2.9는 검색되거나 수집된 데이터의 지시문이 모델 출력에 영향을 줄 수 있음을 다룬다. Hines 등의 Spotlighting 연구(2024)는 문맥의 출처를 표시해 데이터 식별을 도왔다. 저자들은 텍스트 경계 표시만으로 신뢰 경계를 보장하기 어렵다고 보고한다. Microsoft의 공개 방어 설계는 입력 표시 같은 확률적 완화와 권한·데이터 이동을 제한하는 결정적 제어를 함께 적용한다. 이 연구의 모델과 실험 수치는 프로젝트의 로컬 Qwen3 환경에 대한 측정과 구별한다. [NIST AI 600-1 §2.9](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf#page=15) · [Spotlighting 논문 §III·V](https://arxiv.org/html/2403.14720) · [Microsoft 방어 설계](https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks)

고정 시스템 메시지와 직렬화된 증거 데이터를 분리하고, 그 안의 인용·술어·값을 비신뢰 텍스트로 취급한다. 기존 Ollama 클라이언트의 루프백, 로컬 모델, 구조화 응답, 도구 차단을 사용하고 발급 참조 검사와 독립 규칙 재현을 추가한다. 모델이 반환한 데이터로 증거 저장소, 동일성 판정, 규칙 등록, 전송 상태를 갱신하는 경로를 두지 않는다. 근거 변경이나 스냅샷 만료는 이전 결과를 무효화한다. [Ollama 구조화 출력 명세](https://docs.ollama.com/capabilities/structured-outputs) · [프로젝트 내부 LLM 경계](llm.md)

## 비교 평가 적용

- 독립 합성 사례마다 결론의 방향과 논항, 허용 근거 묶음, `H`·`C`의 단독 증인, 시간과 동일성 상태, 기대하는 확정·잠재 판단을 고정한다. 정답에는 등록 규칙 적용 사례와 규칙 외 의미 사례를 구별해 표시한다. 반증, 미지원 전이, 환각, 허위 참조, 비신뢰 원문의 지시문, 반복을 포함한다.
- 동일한 그래프·이력 스냅샷에서 LLM 제안, 규칙, 하이브리드를 비교한다. 같은 구조화 응답을 LLM 단독과 하이브리드에 재사용하면 독립 검증이 제거한 오탐과 추가 비용을 비교할 수 있다. 이 경우 후보 선별과 구조화 제약을 공유한다는 점을 명시한다.
- 신규 결합 결론의 Precision, Recall, F1과 오탐·미탐을 확정·잠재별로 집계한다. 발급 참조 범위 및 원본 일치율과 주석된 근거 묶음 일치율을 각각 센다. 증거 부족과 한도 초과를 별도로 집계하고, 정답이 신규성 불명인 경우를 단순 오답이나 비신규로 합치지 않는다.
- CPU에서 모델별 호출 수, 입력·생성 토큰, 전체 처리 시간과 검사 공백을 기록한다. 실제 토큰 계측이 없는 실패의 비용은 누락으로 표시한다. 모델 호출이 없는 규칙 경로에 대해서도 같은 시간 측정 범위를 사용한다.
