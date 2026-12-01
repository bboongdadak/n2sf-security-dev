# Phase 6.6.1 규칙 기반 추론 선행연구

Phase 6.3의 확인 송신 이력, Phase 6.4의 동일성 판단, Phase 6.5의 출처 보존 그래프 위에서 작동하는 제한적 추론을 조사했다. 이력 `H`, 현재 입력 `C`, 임시 결합 `H∪C`는 같은 수신 범위에서 따로 해석한다. `GraphClaim`은 부정·불확실·가정 주장을 보존하며 직접 추출한 긍정·확실·비가정 주장만 후보 전제로 선택한다. 원본 스키마의 `observed_at`은 관측 정보이고, `Statement`에는 일반적인 유효 구간이 없다. 아래의 적용 방식은 조사 결과를 바탕으로 한 Phase 6.6.1 설계 제안이다. [Phase 6 설계](phase-6-design.md) · [정보 결합 설계](aggregation-design.md) · [Phase 6.5 명세](phase-6-knowledge-graph.md)

## Datalog와 Horn 규칙

Abiteboul·Hull·Vianu의 *Foundations of Databases*는 양의 Datalog를 함수 기호가 없는 규칙과 사실의 집합으로 다루고 최소 모델, 고정점, 증명 의미론을 연결한다. 규칙 본문의 원자는 관계 조인이고, 머리의 변수는 본문에서 결속된다. 재귀 프로그램의 준순진 평가(seminaive evaluation)는 각 반복의 새 사실을 적어도 한 전제에 사용하는 규칙 인스턴스를 계산한다. 유한하고 비재귀적인 규칙 집합은 술어 의존 순서로 평가할 수 있다. [12장 Datalog](https://webdam.di.ens.fr/Alice/pdfs/Chapter-12.pdf) · [13장 Evaluation of Datalog](https://webdam.di.ens.fr/Alice/pdfs/Chapter-13.pdf)

등록 모델에서 타입이 있는 방향 술어, 리터럴 타입과 값, 변수 결속 및 선택한 제약을 검증한다. 반복 변수는 두 전제에서 같은 논항을 요구하며 개체 논항이 다르면 해당 뷰의 동일성 근거가 필요하다. 머리에서 임의 개체나 값을 생성하지 않는 제한을 적용할 수 있다. 전제가 여러 개라면 선택도가 높은 술어·역할·값 색인을 먼저 조회한다. 순환 의존을 등록 시 거절하거나, 재귀를 지원하는 경우 정규 키와 깊이 제한을 사용하고 한도 도달을 공백으로 남기는 방식이 가능하다. 그래프에서 같은 개체를 다시 만나는 경우와 규칙 의존의 순환은 별도로 다룬다.

## 지식 그래프 추론과 모순

OWL 2 RL의 `prp-trp`는 추이성이 선언된 속성에 적용되고, `prp-spo2`는 순서 있는 선언 속성 체인에 적용된다. `prp-pdw`는 서로 배타적인 속성, `prp-npa1`과 `prp-npa2`는 개체 또는 값에 관한 직접 부정 속성 주장과 긍정 주장의 충돌을 확인한다. RDFLib의 공개 OWL-RL 구현에서 `_property_chain`의 순서 있는 조인과 속성 유형 분기, 부정 속성 충돌 검사를 소스 수준에서 확인했다. 이 소스는 술어별 전방 조인과 충돌 검사 구조의 참고 자료다. [W3C OWL 2 RL 표 5](https://www.w3.org/TR/owl2-profiles/#Reasoning_in_OWL_2_RL_and_RDF_Graphs_using_Rules) · [RDFLib OWL-RL 공개 구현](https://github.com/RDFLib/OWL-RL/blob/17c8bc4af6f76aa048d702e72ff56e706b176a61/owlrl/OWLRL.py#L340)

Phase 6.6.1에서는 부재와 명시적 부정을 구별하고, 각 결론과 그 전제의 반증을 해당 뷰의 전체 주장 색인에서 확인한다. 예를 들어 부서가 기관에 소속되고 시스템을 사용하더라도, 기관이 그 시스템을 운영한다는 결론은 별도 규칙 의미와 전제가 필요하다. 값이 서로 다르다는 이유로 일반 속성을 모순으로 판정하면 다중값 관계에서 오탐이 생긴다. 단일값 또는 배타성 조건을 등록한 술어에 한해 같은 대상·적용 시기의 다른 값을 비교하고, 확인된 상충 주장의 원본 참조를 보존한다. 일반 OWL 닫힘의 동등성·공리 전파를 도입하면 별칭의 신뢰 경계가 달라지므로 기존 `MATCH`, `NO_MATCH`, `UNRESOLVED` 판정을 사용한다.

## 시점과 출처

Snodgrass·Ahn의 시간 분류는 데이터베이스에 기록되는 시점과 모델링 대상의 사실 유효 시점을 구별한다. Wałęga 등의 연구는 간격 연산자를 갖는 DatalogMTL에서 연산자와 규칙 형태에 따라 판단 비용이 달라짐을 보인다. Phase 6.6.1의 시간 검사는 명시된 범위 또는 시점에 대한 제한적 비교로 설계할 수 있다. 동시 유효성을 요구하는 규칙에서는 명시 구간의 교집합을 검사하고, 서로 겹치지 않는 구간은 허용하지 않는다. 유효 시점이 필요한데 원본이 이를 제공하지 않으면 잠재성 또는 검사 공백을 남긴다. 원문에서 일정 날짜 값을 확인한 경우에도 그 값이 어떤 사실의 유효 기간을 지시하는지는 해당 술어 의미가 결정한다. [A Taxonomy of Time in Databases](https://www2.cs.arizona.edu/~rts/pubs/SIGMOD85.pdf) · [Tractable Fragments of Datalog with Metric Temporal Operators](https://www.ijcai.org/proceedings/2020/266)

Green·Karvounarakis·Tannen의 *Provenance Semirings*에서는 함께 성립해야 하는 전제를 곱으로, 하나의 결과를 지지하는 대체 도출을 합으로 나타낸다. 프로젝트에는 원본 주장과 동일성 판단을 잎으로, 각 규칙 적용을 자식 전제가 모두 필요한 노드로 표현하는 방식이 적합하다. 정규 결론에 여러 증명 루트가 연결될 수 있다. W3C PROV-DM의 파생과 무효화는 사용한 증거와 결과 수명을 연결하는 참고 모델이다. [Provenance Semirings §4–5](https://www.cs.ucdavis.edu/~green/papers/pods07.pdf) · [W3C PROV-DM 파생](https://www.w3.org/TR/prov-dm/#term-Derivation) · [무효화](https://www.w3.org/TR/prov-dm/#term-Invalidation)

Zhao·Subotić·Scholz는 Soufflé의 전방 반복 평가에서 규칙 번호와 증명 높이를 유지하고, 특정 결론의 최소 높이 증명을 질의 시 복원하는 방법을 제시했다. 공개 구현에서 증명 정보를 고려하는 존재 검사와 깊이를 줄여가며 하위 증명을 복원하는 코드를 확인했다. 최소 높이 증명은 표시 크기와 재생성 비용을 줄일 수 있지만, 전체 대체 증명 중 이력에 독립 증인이 있는지 답하지 못한다. 제한된 표시용 증명 수와 신규성 비교의 작업량을 구분하고, 대체 증인 탐색을 끝내지 못했으면 신규성에 미완료 상태를 기록한다. [Debugging Large-scale Datalog](https://psubotic.github.io/papers/toplas20.pdf) · [Soufflé 규칙 변환](https://github.com/souffle-lang/souffle/blob/2adf8c07210fe54f235e6e2d343c49b9d131463d/src/ast2ram/provenance/ClauseTranslator.cpp#L68) · [Soufflé 증명 복원](https://github.com/souffle-lang/souffle/blob/2adf8c07210fe54f235e6e2d343c49b9d131463d/src/include/souffle/provenance/ExplainProvenanceImpl.h#L92)

## Database inference control과 신규성

Biskup·Wiese의 Controlled Query Evaluation은 관찰자의 사전 지식과 이전 답변이 합쳐질 때 생기는 추론을 고려한다. Biskup·Seiler·Weibert는 이전 답변과 사전 지식을 관찰자의 뷰로 모델링하고 새로 제공할 답변을 추가한 상태의 함의를 검사한다. Phase 6.6.1의 `H`는 같은 범위의 확인 송신 자료로 한정되며 `C`는 정확한 현재 묶음이다. 데이터베이스 응답 변조나 CQE의 기밀성 보증은 적용 범위 밖이다. 신규성은 보존된 원문 자료와 등록 규칙, 평가 한도에 상대적이다. [On Finding an Inference-Proof Complete Database §2](https://dl.ifip.org/db/conf/dbsec/dbsec2006/BiskupW06.pdf) · [Controlled Query Evaluation and Inference-Free View Updates §2](https://opendl.ifip-tc6.org/db/conf/dbsec/dbsec2009/BiskupSW09.pdf)

확정 신규 결합 후보는 `H∪C`에서 타당한 규칙 증명과 실제 현재·이력 기여를 확인하고, 해당 결론을 `H` 또는 `C` 각각에서 직접 확인하거나 독립 증명할 수 있는지 검사한다. 예를 들어 결합 뷰에서 현재 주장이 든 증명이 먼저 발견되어도 이력의 다른 규칙이나 직접 주장으로 같은 결론이 확인되면 이미 관측한 항목이다. 뷰 간 비교 시 결합에서만 입증된 별칭을 이력이나 현재의 증거로 전달하면 귀속 신규성을 놓칠 수 있다. 별칭 자체의 노출을 판단하는 귀속 결론은 새로 연결된 표면 개체와 원본 대상을 구별할 수 있는 키와 구체적인 동일성 증명이 필요하다. 현 입력에 독립 원문 근거가 없는 권위 스냅샷 변경은 기존 노출 상태의 재평가를 유발할 수 있다.

## Phase 6.5 경계와 무효화

Phase 6.5 후보는 최대 두 직접 관계, 세 주장과 한 개의 `UNRESOLVED` 연결을 지원한다. `reattribution`은 탐색할 만한 직접 주장이 없는 현재 개체를 출발점으로 사용한다. 따라서 현재 개체가 직접 주장도 포함하거나 현재 동일성 근거만으로 두 이력 주장이 조인되는 경우에는 후보 또는 증명을 별도로 검토해야 한다. Phase 6.6.1은 필요한 규칙을 현재 주장과 현재 동일성 근거에서 시작하는 제한 조인으로 탐색하고, 기존 후보 경계에서 제외되는 규칙 및 여러 미해결 링크는 지원 범위와 검사 공백에 명시할 수 있다. 잠재 탐색에서 각 미해결 가설의 출처를 추적하고, 여러 가설을 조합한다면 확인된 `NO_MATCH` 및 가설 간 호환성도 검사한다. `PARTIAL`의 검증된 전제는 증명에 활용하며 원본의 검사 공백은 함께 남긴다. [Phase 6.5 후보 제한](phase-6-knowledge-graph.md#조인과-제한-순회) · [Phase 6.4 동일성](phase-6-entity-resolution.md)

Motik 등의 연구에서 사실 삭제 시 대체 도출을 확인해야 하며, 동등 관계 철회는 대표 정규화까지 바꿀 수 있다. Phase 6.6.1은 기존 저장소 토큰, 등록된 정확한 현재 자료, 최신 동일성 자료와 규칙 집합 버전에 결과를 결속하는 구현부터 시작할 수 있다. 변경된 결과를 재사용하기 전에 현재 유효성을 검증하고 다시 계산한다. 전체 증명을 보관하고 영향 범위를 추적하는 점진적 물질화는 이력·동일성·규칙 변경이 모두 드문 운영 환경에서 별도로 평가할 후속 선택지다. [Incremental Update of Datalog Materialisation](https://www.cs.ox.ac.uk/people/ian.horrocks/Publications/download/2015/MNPH15b.pdf) · [Combining Rewriting and Incremental Materialisation Maintenance for Datalog Programs with Equality](https://www.cs.ox.ac.uk/people/ian.horrocks/Publications/download/2015/MNPH15c.pdf)

## 비교 평가 설계

단순 경로 기준은 동일한 스냅샷과 합성 입력에서 구조적 연결을 결론으로 승격하는 동작을 고정한다. 출력의 방향성, 술어·논항 키 및 비교 한도를 문서화한다. 두 방식의 Precision, Recall, F1과 잘못된 결론 수는 독립 정답 결론 키로 측정한다. 신규성 정확도는 `H`·`C`의 독립 증인과 검사 미완료 상태를 주석한 사례에서 비교한다. 근거 정확도는 선택된 주장과 동일성 판정이 실제 원문에 대응하고, 적어도 하나의 주석된 허용 증명에 맞는지 검사한다. 실제 작업량과 지연, 추가 메모리는 공통 그래프 구축 비용과 함께 측정하며 작은 입력의 결과를 운영 규모로 외삽하지 않는다. 로컬 Ollama 추출 사례에는 실제 추출의 원문 좌표 검증과 추론 판정 검증을 포함한다.

독립 합성 데이터에는 유효 규칙, 의미가 성립하지 않는 관계 체인, 후보 바깥 부정, 유효 구간 겹침 및 불일치, 이력 대체 증명, 현재 단독 결론, 새 귀속과 여러 미해결 링크, 동일 입력 재전송, 순환, 수신 범위 불일치, 탐색 중단을 포함한다. 개발 단위 사례와 독립 평가 사례는 원문·식별자·정답을 공유하지 않는다. 기존 사례와 다른 원문으로 검증해 추출 누락과 규칙 추론 누락을 구별한다. [Phase 6 평가 계획](aggregation-design.md#독립-평가-설계)
