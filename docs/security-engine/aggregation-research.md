# Phase 6.1 정보 결합 위험 탐지 선행연구

2026-12-01에 논문 원문, 공식 지침 및 공개 산출물을 확인했다. 아래 수치는 각 연구의 데이터와 채점 방식에서 보고된 값이다. 이 단계의 프로젝트 성능은 [Phase 6.2 설계안](aggregation-design.md)의 독립 평가에서 측정한다.

## 지정 선행연구

### Early Detection of Re-Identification Risk in Multi-Turn Dialogues via Entity-Aware Evidence Accumulation

Lee, Park, Son(2026), *Applied Sciences* 16(8), 3680. 정규식, Presidio, GLiNER의 후보를 유형과 원문 범위로 정규화·중복 제거한다. 발화자와 지시 문맥을 이용해 사용자와 제3자에 증거를 귀속하고, 개체별 후보 풀과 확정 증거 그래프를 유지한다. 간선의 메타데이터는 값, 확정 시점, 추출기 단계, 신뢰도를 가진다. 후보는 명시적 확인 신호, 추출기 교차 확인, 신뢰도 또는 대기 시간으로 승격된다. 동일 속성의 정정은 최신 증거로 교체한다. 개체별 준식별자 유형 가중치와 다양성 보너스(RULE_A), 또는 같은 개체의 이름과 직접 식별자(RULE_B)로 위험 시작 턴을 계산한다. [논문 §3–4](https://www.mdpi.com/2076-3417/16/8/3680#sec4-applsci-16-03680)

내부 평가로 템플릿 기반 W 184건과 변형 스트레스 S 300건을 사용했다. 외부 ABCD 279건은 직접 식별 규칙을 평가하고 PersonaChat은 대리 라벨에 의한 보조 전이 평가다. Switchboard 수동 주석도 보고한다. 지표는 탐지 범위, ±k 턴 정확도(OW@k, SW@k), 탐지 사례의 시작 턴 MAE다. OW@k는 연구 범위에 포함된 사례가 분모다. W 원본 200건 중 기준 규칙을 충족하지 않은 16건은 OW@k에서 제외했다. SW@k는 탐지 사례만 센다. BL3(신뢰도 관문이 있는 NER)의 W/S OW@5는 73.4%/66.3%, 전체 모델은 70.7%/62.3%였다. 전체 모델은 일부 공유 속성 및 간접 표현 집단에서 탐지 범위를 넓혔다. RULE_A 가중치는 휴리스틱이고 평가 대상은 기준 규칙의 충족 시점이다. 합성 생성 스크립트는 저자 요청 경로를 안내하며, 공개된 외부 대화 자료와 별개로 탐지기 구현의 공개 링크는 확인하지 못했다. [논문 §5–7, 표 6·8 및 Data Availability Statement](https://www.mdpi.com/2076-3417/16/8/3680)

개체 귀속과 후보 확정 시점을 기록하고, 최초 위험 탐지 지연과 보류율을 함께 평가한다. 대기 경과와 같은 취지의 중복 입력은 근거로 승격시키지 않는다. 전달 여부가 바뀌거나 정정이 들어오면 현재 판정에서 쓰는 증거와 과거 수신 이력을 각각 보존할 근거가 필요하다. 저자 환경의 GPU 전체 모델과 CPU 축소 모델 간 비용·탐지 범위 차이 역시 프로젝트에서는 조건부 모델 호출을 대조할 이유다. [논문 부록 B.3](https://www.mdpi.com/2076-3417/16/8/3680)

### Beyond Memorization: Violating Privacy Via Inference with Large Language Models

Staab 외(2024), ICLR. 동일 작성자의 게시글을 프로필 단위 입력으로 묶고, 모델에 대상 개인 속성별 근거와 순위가 있는 최대 3개 예측을 요청했다. 주된 데이터 구조는 프로필별 댓글 묶음과 속성별 사람이 정한 값·확실성·난이도다. 별도 챗봇 실험은 대화를 통한 속성 노출 가능성을 조사한다. 핵심 비교는 정적 속성 추론으로, PersonalReddit 520프로필에 주석된 8가지 속성 중 라벨 확실성 3 이상을 기준으로 했다. 논문에서 GPT-4 top-1 85.5%, top-3 95.2%를 보고한다. 값 비교에는 정규화·수치 범위 대조, 일부 자유 응답의 모델 보조 채점과 인간 확인이 사용됐다. 실제 프로필 데이터는 비공개이며 저자는 실험 코드와 별도의 사람이 라벨링한 합성 525건을 공개했다. 합성 사례는 한 질문과 답변을 기반으로 하므로 장기 멀티턴 보안 탐지의 정답표로 쓰기 어렵다. [논문 §4–6, 부록 A/C/F](https://arxiv.org/pdf/2310.07298v2) · [저자 저장소](https://github.com/eth-sri/llmprivacy)

게시글에서 직접 식별자를 가려도 유추 가능한 속성이 남을 수 있다는 실증이다. 프로젝트의 개체 귀속과 출처 검증은 별도로 필요하다. 로컬 LLM의 출력을 근거 ID가 붙은 검토 후보로 받고, 경쟁 설명 및 근거 부족을 표시한다. 지표는 정답을 맞힌 후보 수와 함께 근거를 검증한 위험 판정과 보류를 센다. 논문의 성능 수치를 한국어 업무 입력이나 현재 Ollama 모델에 전이할 근거는 없다. [논문 §5–7](https://arxiv.org/pdf/2310.07298v2) · [Phase 5.7 한국어 정보 추출 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-7-evaluation.md)

### Wizard: A Database Inference Analysis and Detection System

Delugach, Hinke(1996), *IEEE TKDE* 8(1), 56–66. 스키마·인스턴스와 분석가의 도메인 주석을 관계별 개념 그래프(MKC)에 반영한다. 인스턴스화한 그래프 집합(GEM)을 개체·활동·개체와 활동 관계의 세 층과 의미 관계별 facet으로 투영한다. 분석은 전이 가능한 관계에 조인을 적용해 단일 facet 경로의 끝점을 구하고, 공통 축을 가진 facet 사이의 일부 경로를 연결한다. 경로의 의미적 타당성과 전제·결론의 보안 분류를 함께 살펴 잠재 추론 경로를 분류한다. [DOI](https://doi.org/10.1109/69.485629) · [저자 원문 §II–IV](https://www.cs.uah.edu/~delugach/Papers/wizard.pdf)

저자 벤치마크에 대한 프로토타입 경로 사례와 인스턴스 수에 따른 실행 시간을 제시한다. 운영 데이터에서의 탐지 정확도는 보고하지 않으며, 여러 facet 경로는 최악의 경우 조합 수가 지수적으로 늘어난다. 수작업 도메인 모델에 의존하고 원문에는 재현 가능한 공개 소스 링크가 없다. 프로젝트에서는 규칙별로 허용된 관계 방향과 다중 전제 조인을 선언하고 신규 증거에 연결된 이웃만 탐색한다. 도시·기관·인물의 단순 그래프 연결은 결론을 지원하는 근거와 구별한다. [저자 원문 §IV–VII](https://www.cs.uah.edu/~delugach/Papers/wizard.pdf)

### The Inference Problem: A Survey

Farkas, Jajodia(2002), *SIGKDD Explorations* 4(2), 6–11. 접근 통제를 통과한 데이터와 메타데이터로 보호 대상이 간접 추론될 수 있음을 통계 DB, 다단계 보안 DB, 범용 DB, 데이터 마이닝과 웹에서 정리했다. 통계 DB의 질의 크기·겹침 제어 및 결과 변형, 다단계·범용 DB의 스키마, 함수 종속성, 외부 지식, 의미 모델링과 보안 등급을 비교한다. 중점은 기존 알고리즘별 가정과 적용 한계다. 서베이 자체의 단일 검출기, 상태 구조, 새 실험 결과나 소스 공개는 없다. [DOI](https://doi.org/10.1145/772862.772864) · [학회 원문 §2–7](https://kdd.org/exploration_files/farkas.pdf)

프로젝트에는 입력 단독 검사와 결합 검사의 차이를 측정할 위협 모델이 필요하다. 외부 수신자가 이미 가진 정보 전체는 관측하기 어려우므로, 근거가 있는 노출 이력과 정책으로 제공된 배경 지식만 판정에 사용하고 관측 범위를 결과에 남긴다. 정답 없는 조합이나 일반 로그의 부수 정보가 미치는 영향도 평가한다. [학회 원문 §1, §7](https://kdd.org/exploration_files/farkas.pdf)

### PII-TRACE: A Benchmark for Context-Aware PII Detection in Multi-Turn LLM Conversations

Zhang 외(2026), arXiv v1. 식별자 유형과 반복 클러스터를 보존하는 자리표시자로 대화 템플릿을 만든 뒤 턴을 바꿔 쓰고 합성 대리값과 문자 좌표를 복원한다. 데이터는 대화문, 언어·형식·길이, 유형별 `start`/`end`, 언급별 `entity_id`, 별도 민감 속성 층을 가진다. 모델 PII-Tracer는 0.6B 양방향 Qwen3 인코더를 중심으로 4,096토큰 문맥창을 읽는다. 토큰 태깅 헤드는 9개 유형을 37개 BIOES 태그로 예측하고, 문서 민감도 헤드는 보조 학습 신호를 제공한다. 유효 태그 경로를 제약한 디코딩으로 구간을 복원하며 긴 입력에는 겹치는 창도 비교했다. 클러스터 ID는 반복 구간 평가에 쓰이며, 모델 출력은 유형과 구간이다. [프리프린트 §3, 부록 A](https://arxiv.org/html/2609.22200v1)

논문은 13개 언어, 13,148건 중 테스트 1,922건을 보고한다. 문자·구간 P/R/F1, 같은 개체의 모든 반복 언급을 잡은 비율, PII 없는 문서의 오탐을 평가한다. PII-Tracer의 문자 F1은 0.629, 턴을 넘는 반복 언급 전체 탐지율은 0.776, PII 없는 문서 오탐률은 0.385였다. 4,096 단일 창에서 1만 자 이상 대화의 문자 재현율은 0.687이었다. 양방향 문맥의 표면 구간 탐지를 평가하므로 이 수치로 전송 전 판정이나 N2SF 정책 성능을 추정하기 어렵다. 논문 §4.6의 언어별 평가에는 한국어가 포함되고, 현재 공개된 데이터는 영어 합성 500건이다. 저자의 가중치와 디코더는 공개돼 있다. 모델 코드에서 양방향 Qwen3 구성, 두 분류 헤드와 BIOES 전이 제약을 확인했다. [프리프린트 §4](https://arxiv.org/html/2609.22200v1) · [공개 데이터](https://huggingface.co/datasets/perplexity-ai/PII-TRACE) · [공개 모델](https://huggingface.co/perplexity-ai/PII-Tracer) · [디코더 구현](https://huggingface.co/perplexity-ai/PII-Tracer/blob/main/modeling_pii_masking.py)

프로젝트에는 모든 반복·표기 변형의 근거 위치, 깨끗한 대화의 오탐률, 긴 입력에서의 누락을 측정하는 방법을 적용한다. 후보를 평가할 때는 해당 시점까지의 턴만 보며, 한국어 업무 시나리오의 개체 충돌·추론 결론·신규 정보·침해 영향을 별도로 주석한다. 새 토큰 분류기를 설치할 필요 없이 Phase 5.7 결과의 출처 검증을 평가에 활용할 수 있다. [PII-TRACE 부록 A, §4.5–4.6](https://arxiv.org/html/2609.22200v1) · [공통 정보 분석 명세](extraction.md)

## 관련 표준, 연구 및 공개 구현

| 자료 | 실제 방식과 검증 범위 | 프로젝트 적용과 한계 |
| --- | --- | --- |
| OMB M-13-13 부록 및 NIST SP 800-188 | OMB 자료는 별개로 안전해 보이는 공개 데이터가 결합될 때 재식별 또는 보안 영향이 생기는 모자이크 효과를 설명한다. NIST는 준식별자, 보조 정보, 공개 방식, 기관 검토 및 측정 가능한 공개 위험 평가를 다룬다. 정책·기술 지침이며 공통 검출 알고리즘과 성능 수치는 제시하지 않는다. | 수신자 관점의 보조 지식과 결론의 신규성을 위협 모델에 포함한다. 정해진 기관 정책이 있는 배경 정보만 사용하고 보조 지식 미관측은 한계로 남긴다. [OMB 보존본 부록 p.4](https://obamawhitehouse.archives.gov/sites/default/files/omb/memoranda/2013/m-13-13.pdf#page=4) · [NIST SP 800-188 최종판](https://csrc.nist.gov/pubs/sp/800/188/final) |
| Guarnieri, Marinovic, Basin(2017), Angerona | ProbLog/AtkLog로 사용자의 배경 지식·선행 질의와 결과를 모델링한다. 정책은 사용자, 보호 명제와 믿음의 확률 상한을 갖는다. 두 질의 결과가 가능한 경우를 고려해 공개 전후의 위험을 계산한다. 논문은 제한된 언어에서의 보안·계산 가능성 및 프로토타입 성능을 평가하며 ETH는 프로토타입을 제공한다. | 이미 확인된 이력과 현재 전송을 합한 가정 상태를 각각 비교한다. 신뢰할 수 있는 사전 확률, 전체 지식 모델, 닫힌 언어가 없는 자연어 파이프라인의 점수를 확률로 해석할 근거는 없다. [논문 §VI–VII](https://people.inf.ethz.ch/basin/pubs/csf2017-full.pdf) · [ETH 공개 프로토타입](https://infsec.ethz.ch/research/completed/FDAC.html) |
| Pappachan 외, Tattle-Tale 및 확장 연구 | 관계형 DB의 조건부 함수 종속성, 부정 제약 등을 보호 셀에 대해 인스턴스화하고 추론 단서 셀 집합을 관리한다. 직접 및 연쇄 추론을 방지하도록 정책상 숨길 셀을 확장한다. Tax 및 Hospital 계열 데이터로 가려진 셀과 실행 비용을 비교한다. 공개 Java 코드의 `CueSet`에는 보호 셀, 단서 목록, 제약 유형 및 의존성 인스턴스가 있다. | 하나의 결론에 필요한 의존성과 근거 묶음, 연결 규칙 제거 시 결과 변화에 참고한다. 자연어의 열린 스키마와 입력 간 동일성, 전송 이벤트는 별개 검증이 필요하다. [저자 원문 §4–8](https://cs.uwaterloo.ca/~s693zhan/papers/TKDE/2023/TKDE_2023.pdf) · [공개 저장소](https://github.com/zshufan/Tattle-Tale) · [CueSet 구현](https://github.com/zshufan/Tattle-Tale/blob/main/src/main/java/edu/policy/model/cue/CueSet.java) |
| Fellegi–Sunter(1969) 및 Splink | 구조화된 레코드 쌍의 필드 비교 패턴이 실제 일치/불일치 집단에서 나타날 가능도 비로 순위를 매기고, 임계 구간을 두어 연결·비연결·유보로 나눈다. Splink는 공개 코드에서 블로킹 규칙과 여러 필드의 비교·빈도 가중을 제공한다. 원 논문의 핵심 검증 대상은 주어진 오류율에서의 연결 결정이며, 프로젝트용 정확도는 별도 측정이 필요하다. | 유형·기관·식별자·유효 시점으로 후보를 줄이고 독립 근거가 부족하면 유보한다. 동명 때문에 이름 점수만 높거나 일부 속성이 서로 의존할 때 가중치 합을 그대로 쓰면 잘못 병합된다. 과병합과 과분할을 별도로 계측한다. [논문 원문](https://www.cs.cornell.edu/~shmat/courses/cs6434/fellegi-sunter.pdf) · [Splink 공식 저장소](https://github.com/moj-analytical-services/splink) |
| W3C PROV-DM 및 Soufflé | PROV-DM은 개체·활동·행위자와 파생 관계를 정의하는 교환 모델이다. Soufflé는 Datalog 관계와 Horn 절을 처리하고, provenance 모드에서 튜플별 생성 규칙과 최소 높이 증명 트리를 설명한다. 이 자료는 기원 표현과 구현 동작을 확인하는 데 사용했다. | 추출 ID, 관계 양끝, 규칙 버전, 파생 전제, 원문 위치로 이어지는 설명을 유지한다. 한 증명만 보관하면 복수 근거의 철회·정정을 처리하기 어려우므로 서로 다른 정당화 묶음을 구분한다. 두 도구 모두 N2SF 정책, 전송 상태 또는 자연어 검증을 제공하는 근거는 없다. [W3C 권고안](https://www.w3.org/TR/prov-dm/) · [Soufflé 소스](https://github.com/souffle-lang/souffle) · [증명 설명 공식 문서](https://souffle-lang.github.io/provenance) |

## N2SF 상향 판단의 공식 근거

국가정보원·국가보안기술연구소의 「국가 망 보안체계 보안가이드라인 1.0」 제2장 제2절 활동-2-1과 표 2-8은 업무정보의 C/S/O 분류 기준을 제시한다(인쇄 p.41–42). 정보시스템에 대한 최고 처리 등급 적용 예시는 분류 대상이 정보시스템이다. 업무정보가 결합되어 중요도 또는 침해 영향이 커졌는지는 아래 기본지침 조문에 따라 별도로 판단한다. 국가사이버안보센터 구 게시 경로는 응답을 확인하지 못해 교육기관 배포본을 대조했다. [서울시교육청 배포 페이지](https://www.sen.go.kr/user/bbs/BD_selectBbs.do?q_bbsDocNo=20260106133918330&q_bbsSn=1066) · [국립목포대 배포 원문](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250575/download.do)

국가정보원 「국가 사이버보안 기본지침」 제39조의2는 각급기관의 장이 업무 기능별 업무정보를 기밀·민감·공개로 분류하도록 하고, ④는 두 조건에서 등급을 상향 조정할 수 있다고 규정한다. 첫째, 공개·민감 개별 정보와 더 높은 등급 정보 간 집합·결합·연계다. 둘째, 공개·민감 개별 정보와 동일 등급 정보 간 집합·결합·연계로 중요도 또는 침해 영향이 커지는 경우다. 행정안전부 지침도 두 조건을 두고 있다. 제39조의3의 처리 요건 및 제39조의5의 보안통제는 기관의 등급 식별과 별도로 적용되는 운영 규정이다. [국가사이버안보센터 기본지침 p.44](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=58) · [p.45](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=59) · [행정안전부 사이버보안지침](https://www.law.go.kr/admRulInfoP.do?admRulSeq=2100000285136&chrClsCd=010201)

Phase 6.2에서는 기관 정책으로 확인된 상위 등급 정보와의 의미적 연계, 동일 등급 결합이 드러낸 새 사실 또는 노출 정밀도 증가를 각각 평가한다. 근거가 있는 업무 기능, 파생 명제, 피해 대상과 영향, 적용한 기관 정책 버전으로 상향 검토를 설명한다. 알려진 등급 정보끼리 묶였다는 이유만으로 상향할 근거는 없다. 정책 미등록과 분석 불확실은 보류 사유를 반환하고, 등급 확정은 각 기관 권한 범위에 둔다. 현재 단계의 근거는 기본지침 조문이며, 배포 대상 기관의 세부 등급 목록과 정책표는 구현 전에 확정해야 한다. [국가 사이버보안 기본지침 제39조의2](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=58) · [제39조의2 ④ 제2호](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=59)

## 설계와 평가에 반영할 결론

- 현재 의미가 유효한 주장과 상대가 실제 받은 과거 정보를 별도로 모델링한다. 전송 전에는 해당 전송 대상의 확인 이력과 현재 전송 예정 정보로 가정 판정을 계산한다. 전송 확인은 외부 수신 증거로만 갱신한다. 차단 기록 및 정보 범위가 미확인인 기록은 확인된 외부 누적 이력의 전제로 쓰지 않는다. 기관·사용자·세션·목적지 경계를 지키고 서버가 검증한 문맥을 사용한다. [공통 데이터 모델](data-model.md) · [ADR-008](decisions.md#adr-008-요청-문맥과-업무-식별자-범위) · [Angerona 논문 §VII](https://people.inf.ethz.ch/basin/pubs/csf2017-full.pdf)
- `Statement`의 추출 근거 `(input_id, start, end)`와 추론 전제 ID를 재사용한다. 연결이 보류된 언급, 부정·불명·가정·정정 전 진술을 구분한다. 동일 입력의 여러 구간이나 여러 추출기가 짚은 한 문장은 추출 검증에는 도움이 되지만 여러 입력의 근거를 요구하는 결합에서는 한 출처다. [공통 데이터 모델](data-model.md) · [Phase 5.7 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-7-evaluation.md)
- 규칙·범위가 제한된 연결과 후보 탐색으로 비용의 기준선을 만든다. 구문과 출처를 확인한 주장을 전제로 사용한다. 로컬 LLM은 허용 후보와 근거를 받는 보조 경로로 측정한다. Phase 5.7의 1.7B 독립 합성 평가에서 사례 시간 중앙값은 14.76초였고, 12건 중 11건이 `PARTIAL`이었다. 현재 추출의 근거 누락과 모델 비용을 그대로 고려한다. [Phase 5.7 평가](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/phase-5-7-evaluation.md)
- 골드 구조화 사실을 받는 결합 단독 실험과 실제 추출부터 시작하는 종단 실험을 함께 설계한다. 순수 단일 입력, 무조건 누적, 개체·경계 검증이 있는 규칙, 규칙과 로컬 LLM을 같은 시나리오로 비교한다. 시나리오 및 개체가 분리된 고정 평가셋에 최소 근거 집합, 위험이 처음 가능해진 턴, 기대 등급 권고와 유보, 목적지와 최종 전송 상태를 주석한다. 정상 대화 오탐과 유보를 함께 보고하며 미래 턴 또는 확인되지 않은 전송 정보를 어느 시점의 평가에도 소급해 넣지 않는다. [Early Detection 논문 §5–7](https://www.mdpi.com/2076-3417/16/8/3680) · [PII-TRACE §4](https://arxiv.org/html/2609.22200v1)

공개 코드와 데이터의 존재는 저장소, 카드 및 원문에서 확인했다. 외부 코드 실행, 가중치 설치, 연구 결과 재현은 이 문헌 검토의 범위 밖이다.
