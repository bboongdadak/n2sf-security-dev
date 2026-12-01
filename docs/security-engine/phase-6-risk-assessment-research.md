# Phase 6.7 정보 결합 위험 평가 선행연구

## 공식 근거 확인

기준일은 2026년 12월 1일이다. 국가사이버안보센터 PDF의 파일명에는 2023년 날짜가 포함되지만 확인한 표지는 2026.5.1 개정판이다. 제2조 제15·17·18호의 업무정보 분류 정의와 제39조의2 제4항의 양 호를 기준으로 삼았다. 제39조의3과 제39조의5는 처리 위치와 보안통제의 별도 근거다. 적용 기관의 세부 지침과 승인 범위는 운영 정책 확정 단계에서 확인한다. [개정판 표지](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=1) · [제2조](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=19) · [제39조의2 제1호](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=58) · [제2호 및 처리 규정](https://www.ncsc.go.kr/template/resources/file/nis_guide_lines_2023_1_31.pdf#page=59) · [정보공개법 제9조](https://www.law.go.kr/법령/공공기관의정보공개에관한법률/제9조)

2025.9 발간 「국가 망 보안체계 보안 가이드라인」 1.0 본문, 보안통제 항목 해설서 및 정보서비스 모델 해설서 2·5의 발행 문서를 국립목포대 재게시 첨부에서 확인했다. 기존 국가사이버안보센터 가이드라인 게시 주소는 조회 당시 404를 반환했다. KISA의 2026년 도입 지원 공고에서도 발행 버전 및 기관별 적용 대상·분류 수행을 확인했다. [국가사이버안보센터 기존 게시 주소](https://www.ncsc.go.kr/main/cop/bbs/selectBoardArticle.do?bbsId=Notification_main&nttId=218022&pageIndex=1&searchCnd2=) · [국립목포대 첨부](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/278520/artclView.do) · [KISA 공고](https://www.kisa.or.kr/401/form?lang_type=KO&page=&postSeq=3626)

| 발행 문서 위치 | 확인 내용과 설계 적용 |
| --- | --- |
| 본문 제1장 제3절, 활동-2-1, 표 2-8·2-9 | 업무정보의 C/S/O 기준과 정보시스템 등급의 분류 단위를 각각 확인했다. 업무 기능과 정보의 근거를 증빙에 결속한다. 시스템 최댓값 방식은 평가의 비교군에서만 업무정보 권고에 적용해 본다. [인쇄 22~23쪽](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250575/download.do#page=23) · [인쇄 41~43쪽](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250575/download.do#page=42) |
| 부록 1 제1장 제1절 및 제4장 제1절 | LP-M4의 권한과 정보 범위 연계, IF-8 미인가 전송 통제, IF-9 출발지·목적지 식별·인증, IF-14 등급 기반 통제, IF-M1 정책·예외 문서화와 IF-M2 기록·보존을 확인했다. 위험 판정은 신뢰된 귀속과 범위가 필요하고, 적용 통제는 Flow Control이 확인한다. [권한](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250570/download.do#page=27) · [정보흐름](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250570/download.do#page=65) |
| 부록 2 모델 2·5, 각 제2장 제2절 | 생성형 AI 활용과 공공데이터의 외부 AI 융합 시나리오는 위치·주체·객체와 처리할 업무정보를 함께 모델링한다. 해당 경로를 구별하는 사례로 참고하며 운영 수신자의 접근 능력은 별도 증빙으로 검증한다. [모델 2 인쇄 11~13쪽](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250571/download.do#page=12) · [모델 5 인쇄 11~12쪽](https://mnuk2.mokpo.ac.kr/bbs/mnusecu/1544/250574/download.do#page=12) |

## 선행연구와 공개 구현

| 1차 자료 | 확인 결과와 설계 적용 |
| --- | --- |
| Ganta, Kasiviswanathan, Smith (2008), *Composition Attacks and Auxiliary Information in Data Privacy* | 독립 공개본의 교집합이 추가 노출을 일으킬 수 있음을 준식별자와 모집단 중첩이 있는 정형 데이터에서 평가한다. 수신자가 가진 보조 정보와 실제 조인 키를 전제로 명시한다. 정형 데이터 실험치의 대화 일반화는 검증하지 않았다. [논문 §§2–3](https://arxiv.org/pdf/0803.0032) |
| Yip과 Levitt (1998), *Data Level Inference Detection in Database Systems* | 사용자별 열람 이력과 현재·파생 정보를 비교하는 추론 탐지 방식 및 연구 프로토타입을 설명한다. 범위별 확인 이력과 현재 기여의 비교, 탐색 비용 한도에 참고한다. 정형 질의 가정과 공개 실행 소스 미확인으로 텍스트 위험 성능은 독립 평가한다. [논문 §§2–5](https://seclab.cs.ucdavis.edu/papers/secfound.pdf#page=2) |
| FIPS 199, NIST SP 800-60 Rev.1 | 기밀성·무결성·가용성의 영향에 따른 정보 유형·시스템 분류를 다룬다. SP 800-60은 개별 유형의 최대 영향과 정보 집합으로 발생하는 추가 영향을 설명한다. 동일 영향 축과 문맥을 유지한 전후 비교를 차용하고, C/S/O 값의 치환은 사용하지 않는다. [FIPS 199](https://csrc.nist.gov/pubs/fips/199/final) · [SP 800-60 §4.4.2.1](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-60v1r1.pdf#page=35) |
| NIST SP 800-30 Rev.1, IR 8286D-upd1 | 가능성과 영향의 구별, 임무·업무 의존성과 이해관계자에 미치는 영향을 설명한다. 수신자 결합 가능성, 영향 대상 및 결과의 근거를 서로 다른 필드로 둔다. [SP 800-30 §3.2](https://csrc.nist.gov/pubs/sp/800/30/r1/final) · [IR 8286D-upd1](https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8286D-upd1.pdf) |
| 미국 EO 13526 §1.7(e) 및 ISOO 2017-02 | 개별 비분류 자료의 집합이 추가 연계를 드러내는 경우의 미국 분류 요건과 권한을 설명한다. 원래 표시·결합 산출물·결정 권한을 구별하는 사례다. 미국 제도의 신규 연계 요건은 한국 기본지침의 적용 요건으로 가져오지 않는다. [EO 13526](https://www.archives.gov/isoo/policy-documents/cnsi-eo.html) · [ISOO Notice 2017-02](https://www.archives.gov/files/isoo/notices/notice-2017-02.pdf) |
| NIST SP 800-162 및 SP 800-205 | 주체·객체·행위·환경의 속성으로 접근을 판정하며, 속성의 권한 있는 발급과 보증을 설명한다. 기관·대상·업무·수신 경계 및 시간의 권위를 확인하는 계약에 적용한다. [SP 800-162](https://csrc.nist.gov/pubs/sp/800/162/upd2/final) · [SP 800-205](https://csrc.nist.gov/pubs/sp/800/205/final) |
| Open Policy Agent | 문서와 소스에서 검증 후 정책 번들 활성화, 리비전과 결정 로그 마스킹을 확인했다. 새 번들이 실패해 구본을 유지하는 동작이 있으므로 우리 계약에는 구본의 만료·철회·범위 재검증을 둔다. [OPA 번들](https://www.openpolicyagent.org/docs/management-bundles#signing) · [결정 로그](https://www.openpolicyagent.org/docs/management-decision-logs) · [활성화 소스](https://github.com/open-policy-agent/opa/blob/main/v1/plugins/bundle/plugin.go) |
| Cedar | 공식 문서와 코어 구현에서 주체·행동·리소스·문맥과 결정 진단을 확인했다. 구조 검증과 규칙별 진단을 참고한다. 오류 정책을 건너뛰는 Cedar의 기본 동작은 필수 검사 완료의 근거로 사용하지 않는다. [Cedar 권한 평가](https://docs.cedarpolicy.com/auth/authorization.html) · [평가 구현](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-core/src/authorizer.rs) |

공개 구현은 문서와 소스를 정적으로 대조했다. Phase 6.7 설계는 기존 증명과 보호 경계를 재사용하며 해당 정책 엔진을 의존성으로 채택하지 않는다. [위험 평가 설계](phase-6-risk-assessment-design.md)
