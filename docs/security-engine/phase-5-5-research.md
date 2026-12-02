# Phase 5.5 선행연구

## 결과 탐색

### Neo4j Browser

결과 프레임은 하나의 쿼리 결과를 그래프, 표, RAW, 실행 계획의 여러 관점으로 보여 준다. 그래프에서는 확대·축소, 화면 맞춤, 전체 화면을 지원하고 노드나 관계를 선택하면 속성을 볼 수 있다. `CypherFrame.tsx`는 응답에 맞춰 표시 가능한 관점을 결정한다. `VisualizationView.tsx`는 결과 레코드에서 노드와 관계를 꺼내고 노드를 ID로 중복 제거한 뒤 선택 상세 패널과 초기 화면 맞춤을 연결한다. [결과 프레임 문서](https://neo4j.com/docs/browser/operations/result-frames/) · [CypherFrame 구현](https://github.com/neo4j/neo4j-browser/blob/master/src/browser/modules/Stream/CypherFrame/CypherFrame.tsx) · [VisualizationView 구현](https://github.com/neo4j/neo4j-browser/blob/master/src/browser/modules/Stream/CypherFrame/VisualizationView/VisualizationView.tsx)

Playground에서도 하나의 완료 응답을 개요·근거·그래프·목록·진단·JSON에서 공유한다. 그래프는 개체 ID로 노드를 배치해 동명 개체를 구별하고, 방향이 있는 간선에서 긍정·부정·불확실성·가정을 텍스트와 시각 스타일로 구분한다. 선택 상세에는 개체 ID, 술어 및 원문 구간을 연결한다. Neo4j의 이웃 조회와 관계 자동 보완은 데이터베이스의 추가 쿼리를 전제한다. Playground 간선의 출처는 현재 `AnalysisResult`에 담긴 검증된 관계로 한정한다. [VisualizationView의 관계 조회와 노드 처리](https://github.com/neo4j/neo4j-browser/blob/master/src/browser/modules/Stream/CypherFrame/VisualizationView/VisualizationView.tsx)

### OpenSearch Dashboards Discover

Discover는 결과 표에 문서 요약을 표시하고 행을 펼치면 해당 문서를 표와 JSON으로 탐색할 수 있다. `default_discover_table/table_row.tsx`는 펼친 행에 동일 문서의 `DocViewer`를 렌더링한다. `doc_viewer.tsx`는 같은 `hit`를 관점별 탭에 넘긴다. 이 방식은 목록에서 상세로 이동해도 선택한 항목과 문맥이 유지되는 구조다. [Discover 문서](https://docs.opensearch.org/latest/dashboards/discover/index-discover/) · [TableRow 구현](https://github.com/opensearch-project/OpenSearch-Dashboards/blob/main/src/plugins/discover/public/application/components/default_discover_table/table_row.tsx) · [DocViewer 구현](https://github.com/opensearch-project/OpenSearch-Dashboards/blob/main/src/plugins/discover/public/application/components/doc_viewer/doc_viewer.tsx)

Playground에는 상태와 집계가 있는 개요를 먼저 보여 주고 원문 구간, 개별 진단과 JSON을 필요할 때 열 수 있도록 적용한다. Discover의 검색 인덱스, 시간 히스토그램, 저장된 쿼리는 여러 문서를 탐색하는 기능이다. Playground의 탐색 범위는 현재 분석 결과이며 JSON 검색·복사는 브라우저에서 정수로 변환하기 전의 서버 직렬화 값을 기준으로 한다. [Discover 문서](https://docs.opensearch.org/latest/dashboards/discover/index-discover/)

### LangExtract 근거 시각화

`visualization.py`는 `char_interval`의 양 끝을 기준으로 원문을 표시하고 선택한 추출 항목의 분류, 속성, 주변 문맥을 연동한다. 소스와 속성 값은 HTML 이스케이프를 거치며 스크립트에 들어가는 JSON은 별도로 이스케이프한다. Playground에서는 기존 반개방 구간을 근거 표시 기준으로 사용하고, 브라우저에서 Python의 코드 포인트 좌표를 JS 문자열의 UTF-16 인덱스로 사용할 경우 보조 평면 문자를 고려해 변환한다. 분석문과 JSON의 텍스트는 DOM 텍스트 노드로 출력할 수 있다. [LangExtract 시각화 구현](https://github.com/google/langextract/blob/main/langextract/visualization.py)

## 절 분석과 의미 검증

### ClausIE

ClausIE는 Stanford 의존 구문 분석으로 영어 절과 성분을 찾고, 절 유형에 따라 필수 성분을 선택한 뒤 응용에 필요한 삼항 또는 다항 명제를 생성한다. 병렬 접속이 동사와 목적어에 각각 걸리는 경우 성분 단위로 처리한다. 저자들의 오류 분석은 구문 분석 오류와 집합으로만 성립하는 병렬을 개별 명제로 확장했을 때의 오탐을 보고한다. Max Planck의 원본 소스 ZIP은 조회 시 HTTP 403을 반환했다. 저자 논문과 MinIE 저장소에 포함된 ClausIE의 `detectClauses`·`generatePropositions`, 별도 Maven 이식판의 `ClauseDetector`를 대조했다. [공식 프로젝트](https://www.mpi-inf.mpg.de/departments/databases-and-information-systems/research/ambiverse-nlu/clausie) · [WWW 2013 논문](https://www.uni-mannheim.de/media/Einrichtungen/dws/Files_People/Profs/rgemulla/publications/delcorro13clausie.pdf) · [MinIE의 ClausIE 구현](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/clausie/ClausIE.java) · [Maven 이식판 ClauseDetector](https://github.com/26hzhang/ClausIE/blob/master/src/main/java/de/mpii/clausie/ClauseDetector.java)

한국어에서는 지원 술어의 활용형과 조사에 근거해 `-지만`, `-고`, `-며`, `-는데`, `-으나`의 절 경계를 찾을 수 있다. `반면`은 앞뒤에 개별 술어가 있는지 확인하며, `및`은 명사구 나열과 술어가 있는 절 병렬을 구별한다. 선행 절의 논항은 같은 문장 안에서 명시적으로 확인된 유일한 선행사이고 후행 절의 나머지 논항과 방향이 확인될 때 공유할 수 있다. 새 주어 또는 다른 가능한 선행사가 있으면 후행 절의 논항을 다시 판정한다. 공유한 논항은 선행 언급과 후행 술어의 원문 위치를 함께 보존한다. 조사만으로 구별하기 어려운 화제 전환이나 여러 선행사가 있는 경우 후보를 보류할 근거가 된다. [ClausIE 논문의 병렬 성분 처리와 오류 분석](https://www.uni-mannheim.de/media/Einrichtungen/dws/Files_People/Profs/rgemulla/publications/delcorro13clausie.pdf#page=6)

### MinIE

MinIE는 ClausIE 명제를 입력으로 받아 극성, 양태, 발화 출처와 수량을 의미 주석으로 분리한다. `MinIE.java`는 절과 명제를 만든 뒤 명제별로 `setPolarity`와 `setModality`를 수행한다. 논문은 부정 범위, 초점, 이중 부정을 연구 범위 밖으로 명시한다. Phase 5.5에서는 술어 및 절에 속하는 표지를 먼저 찾고, 조건과 가정의 적용 범위가 확인되는 경우 그 상태를 삼항과 함께 보존하는 방식이 적합하다. 중첩 부정이나 판단 불가의 범위가 모호하면 보류를 남길 수 있다. [EMNLP 2017 논문](https://aclanthology.org/D17-1278.pdf#page=5) · [MinIE 구현](https://github.com/uma-pi1/minie/blob/master/src/main/java/de/uni_mannheim/minie/MinIE.java)

### LangExtract 정렬과 추출 패스

`resolver.py`는 원문의 토큰 위치를 문자 구간으로 변환하고 정확·부분·퍼지 일치를 구분한다. 처리 범위를 나누거나 패스를 반복할 수 있는 구조는 누락 검토에 참고할 수 있다. 정확한 인용은 후보의 출처를 찾는 조건이다. 논항의 방향, 값의 귀속 및 주장 상태는 인용을 확인한 뒤 별도로 판정해야 한다. 보안 분석의 채택 기준에는 정확한 원문 좌표를 사용하고, 복구가 필요하면 우선 독립 규칙으로 확인 가능한 후보를 검증한다. 추가 모델 호출을 검토할 경우에는 분석 공백과 대상 구간을 특정할 수 있어야 하며 기존 총 호출 수와 전체 마감 안에서 처리한다. [LangExtract 저장소와 다중 패스 예시](https://github.com/google/langextract#romeo-and-juliet-full-text-extraction) · [정렬 구현](https://github.com/google/langextract/blob/main/langextract/resolver.py)

## 한국어 형태소 분석의 적용 범위

Kiwi는 세종계획 말뭉치와 모두의 말뭉치 기반의 C++ 형태소 분석기를 Python으로 감싼다. `Kiwi.tokenize` 결과에는 품사와 문자 단위 `start`, `len`이 있다. 따라서 `EC` 연결어미, `JKS` 주격, `JKO` 목적격, `JX` 보조사 구분을 절과 논항 후보 선정에 이용할 수 있다. 활용형에서 토큰 좌표가 겹치거나 `len`이 0인 예가 있으므로 `Token.form`을 원문 근거로 복사하기 전에 실제 원문 구간을 확인해야 한다. 품사는 의존 구문·생략 선행사·발급 범위·주장 상태를 판정하는 데 쓰는 신호 중 하나다. [Kiwi 코어 문서](https://github.com/bab2min/Kiwi/blob/main/README.md) · [kiwipiepy 사용 예시](https://github.com/bab2min/kiwipiepy/blob/main/README.md) · [Python 래퍼 구현](https://github.com/bab2min/kiwipiepy/blob/main/kiwipiepy/_wrap.py)

| 항목 | 확인 범위 |
| --- | --- |
| Python 3.12 | `kiwipiepy` 0.25.1은 Python 3.9 이상을 선언하고 Linux x86-64·ARM64에 `cp39-abi3` wheel을 제공한다. 일반 CPython 3.12에서 해당 플랫폼의 안정 ABI를 사용하는 배포 형태다. [배포 파일](https://pypi.org/project/kiwipiepy/0.25.1/#files) · [빌드 설정](https://github.com/bab2min/kiwipiepy/blob/main/setup.py) · [ABI 태그 명세](https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/#abi-tag) |
| CPU | C++ README의 AVX2 `base --largest` 예시에서 로딩 982ms, 분석 1.03~1.91ms/줄이다. 오타 교정 예시는 로딩 9.41초, 분석 1.75~2.89ms/줄이다. 대상 입력의 길이, 사전과 분석 옵션에 따라 비용이 달라진다. [공식 실행 예시](https://github.com/bab2min/Kiwi/blob/main/README.md#L69-L120) · [Python 시간 측정 코드](https://github.com/bab2min/kiwipiepy/blob/main/evaluate.py) |
| 메모리·배포 크기 | 같은 C++ 예시의 `Mem Usage`는 각각 278.129MB와 693.945MB다. Linux x86-64용 0.25.1 wheel은 11.9MB, 0.25.0 모델 소스 배포본은 87.9MB다. 압축 배포 크기와 실행 메모리는 별개다. [공식 실행 예시](https://github.com/bab2min/Kiwi/blob/main/README.md#L69-L120) · [wheel](https://pypi.org/project/kiwipiepy/0.25.1/#files) · [모델 배포본](https://pypi.org/project/kiwipiepy-model/0.25.0/#files) |

위 수치는 공식 예제와 배포 메타데이터에서 확인했다. 프로젝트 환경의 Python 3.12 첫 분석 시간, 이후 중앙값·P95, 프로세스 최대 RSS, Ollama 동시 실행 비용은 측정하지 않았다. 현재 의존성으로는 알려진 연결어미와 술어, 조사, 위치가 확인되는 단순 병렬 및 값 귀속을 검증할 수 있다. 자유 어순, 조사 생략, 관형절과 중첩 부정처럼 후보가 여럿인 문장에서는 형태소 분석으로 범위를 좁힐 수 있으며 구문·의미 검증이 추가로 필요하다. 도입 판단에는 별도 합성 평가에서 회수한 주장과 추가 오탐, 설치·메모리·지연 비용을 함께 측정할 수 있다.

## 속성 누락에 대한 적용

Phase 5의 공공기관 최종 세트에서는 정답 다섯 건 가운데 예산 한 건만 회수해 정밀도 100%, 재현율 20%, F1 33.3%를 기록했다. 원시 투영과 검증 후 투영 모두 일정·IP·두 식별코드를 놓쳤다. 하이브리드가 일부 값의 위치를 보존한 사실과 값의 소유 관계를 회수하지 못한 사실을 구분해야 한다. 이 집계만으로 미회수 건 각각의 원시 후보 오류를 특정할 수는 없다. [Phase 5 평가 결과](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/docs/security-engine/extraction-evaluation.md#개체속성관계-정확도)

현재의 값 정규화는 형식과 범위를 확인한다. Statement 복구에는 여기에 더해 `개체의 속성명은 값`처럼 논항을 묶는 명시적 표현, 동일 절의 원문 범위, 유일한 개체 귀속, 지원하는 술어 어휘를 확인해야 한다. 특히 IP와 식별코드는 값이 같아도 귀속 개체나 발급자 범위를 따로 검증한다. 일정·날짜, 예산, 평가 등급·점수는 시간 표현이나 숫자만 발견한 경우와 개체에 귀속된 경우를 구별한다. [원래 분석 명세](extraction.md) · [개체 및 식별자 범위 결정](decisions.md#adr-012-입력-내-개체-식별)
