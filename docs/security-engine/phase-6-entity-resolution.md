# Phase 6.4 입력 간 개체 식별

## 근거와 권한 경계

`CrossInputEntityReference`는 누적 범위, 송신 시도, 입력, 분석, 개체 ID와 근거 상태를 묶는다. `MentionEvidenceReference`는 원본 언급 ID와 정규화 전 `SourceSpan`을 보존한다. 관계 판단에는 직접 추출한 주장 ID를, 검증 식별자 판단에는 발급 자료의 검증 레코드 ID를 남긴다. `CanonicalEntity`에는 지역 개체의 참조와 언급을 모으고, `IdentityLink`에 쌍별 판정과 사유를 기록한다. 원본 `InputData`와 `AnalysisResult`는 Phase 6.3 저장소의 불변 스냅샷을 따른다. [증거 저장소](phase-6-evidence-store.md)

신뢰 호출자는 정확한 범위에 결속된 `IdentityAuthoritySnapshot`을 전달한다. 승인한 발급자와 네임스페이스는 보존 범위 안에서 식별 값의 안정성과 유일성, 개체별 단일 값을 보장해야 한다. 검증 레코드는 특정 분석의 특정 개체에 결속한다. 기존 분석의 추출 코드는 `(namespace, value)`로만 후보를 찾는다. 확정 검증에는 독립적으로 확인한 `(issuer, namespace, value)`를 사용한다. 검증 식별자는 발급자가 부여한 대소문자, 구두점, 선행 0을 그대로 보존한다. 발급 자료의 인증과 권한 확인, 유효 기간 관리, 철회를 반영한 최신 스냅샷 공급은 신뢰 호출자의 책임이다. 발급자와 값의 결합이 식별 범위를 정의하는 선례로 OIDC의 `iss`와 `sub` 계약을 참고했다. [OpenID Connect Core §5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)

## 후보와 연결

1. 같은 누적 범위 안에서 유형과 정규화한 이름·별칭, 검증 식별자, 추출 식별자 및 방향을 보존한 관계 문맥을 색인한다. 한 쌍이 여러 색인에서 나와도 한 번 평가한다. 이름에는 NFC, 대소문자 접기, 공백 정리를 적용한다. 별칭은 기존 분석이 같은 지역 개체에 귀속한 다른 표면형에서 얻는다. [Papadakis 외, Supervised Meta-blocking](https://www.vldb.org/pvldb/vol7/p1929-papadakis.pdf) · [Unicode UAX #15](https://www.unicode.org/reports/tr15/)
2. 호환되는 유형에 공통 검증 식별자가 있고 충돌이 없을 때 확정 후보가 된다. 이름, 별칭, 발급 미확인 코드와 관계 일치는 후보 근거로 보존한다. 동일한 발급자와 네임스페이스의 상충 값을 검증한 경우, 또는 개체 유형이 다르면 연결을 배제한다. 방향과 술어가 같고 상대 개체의 검증 키나 유형·이름이 일치하는 직접·확실·비가정 관계에서 극성이 반대이면 연결을 보류한다. 상대 개체가 다르다는 사실만으로 비배타적 관계에서 충돌을 선언할 수 없다. 관계가 후보 평가를 보완한다는 연구를 참고하고 보류 조건은 이 프로젝트의 규칙으로 정했다. [Bhattacharya·Getoor, Collective Entity Resolution in Relational Data](https://users.soe.ucsc.edu/~getoor/Papers/bhattacharya-tkdd07.pdf)
3. 공통 검증 식별자가 있는 쌍으로 잠재 그룹을 찾는다. 해당 그룹 전체에서 서로 다른 입력의 모든 쌍에 직접 확정 근거가 있고 충돌이 없는지 검사한다. A–B와 B–C가 서로 다른 발급 자료로 연결되고 A–C 근거가 없다면 해당 그룹을 보류한다. 이름이나 문맥을 공유하는 약한 후보는 확정 그룹을 넓히지 않는다. [Baas 외, Exploiting Transitivity Constraints for Entity Matching in Knowledge Graphs](https://arxiv.org/abs/2104.12589)

## 이력, 임시 평가와 재검증

`EntityResolver.resolve`는 Phase 6.3에서 실제 전달이 확인된 자료로 이력 뷰를 생성한다. 이미 등록한 정확한 `PendingExposure`를 전달하면 별도 임시 뷰를 계산한다. 대기 입력의 연결과 충돌은 이력 뷰에 반영되지 않는다. 예약 없이 차단하는 상태 전이는 이력 버전을 유지할 수 있으므로 임시 뷰는 이력 토큰과 함께 등록된 후보의 내용과 대기 상태를 확인한다.

`is_current`는 같은 해석기가 반환한 원래 결과를 대상으로 이력 토큰, 최신 발급 자료, 필요한 경우 대기 후보의 상태와 내용을 확인한다. `revalidate`는 현재 스냅샷과 제공된 최신 발급 자료로 다시 평가하고, 이전에 확정됐으나 새 평가에서 지지되지 않는 링크를 알려준다. 검사 공백은 이력 또는 현재 분석 상태에서 전달하고, 모호한 후보와 후보 한도는 별도 식별 공백으로 기록한다. `COMPLETE`는 평가한 스냅샷 범위의 식별 검사를 완료했다는 상태다. 송신 적합성은 후속 흐름 통제 단계에서 판단한다.

기본 설정은 뷰마다 고유 후보 쌍 1,000개와 근거 처리 단위 20,000개를 허용한다. 근거 한도에는 언급 및 식별자 수집, 관계 색인 항목, 후보 비교 시도 및 링크에 담는 근거 참조가 포함된다. 분석 개체·주장 한도는 각각 2,000개·6,000개이며, 색인하는 이름의 원문 길이는 256 코드 포인트까지다. 한도에 도달해 검사를 끝내지 못하면 해당 뷰는 공백을 보고하고 병합을 보류한다. 보존 중인 시도를 가리키지만 정확한 개체로 해석할 수 없는 검증 레코드도 검사 공백에 표시한다.

```python
from security_engine.engines.aggregation import EntityResolver

resolver = EntityResolver(store)
store.stage(pending)
assessment = resolver.resolve(scope, authority=authority, current=pending)
review = resolver.revalidate(assessment, authority=latest_authority, current=pending)
```

권한이 확인된 소비자는 `store.resolve_entity(scope, reference, token)`으로 확인 이력의 원본 개체와 언급, 입력, 영수증을 조회한다. 관계 근거의 시도·입력·분석·주장 ID는 기존 `EvidenceReference` 조회 계약에 따른다.

## 독립 합성 평가

개발 단위 테스트와 별도로 Supervisor가 합성 사례의 개체 정답과 입력을 구현 결과를 보기 전에 고정했다. 각 사례는 별도 저장소에 적재하며, 초점 개체만 채점한다. 문맥 상대 개체는 관계 근거로 사용한다. 실제 입력 생성과 추출 정확도에 의한 변동을 제외하기 위해 동일한 합성 `AnalysisResult`와 송신 확인 스냅샷을 두 방식에 사용한다.

기준 방식은 이름과 별칭에 NFKC, 대소문자 접기, 공백 정리를 적용해 이름의 호환 문자 변형까지 비교한다. 범위 내에서 정규화한 이름이 일치하는 쌍을 연결한 뒤 연결 성분을 통합한다. 두 방식 모두 같은 범위 분리를 적용한다. 예측과 정답을 각 통합 그룹 안의 입력 간 개체 쌍으로 펼친다. 후보에 오르지 않은 정답 쌍도 FN으로 집계하며, 다른 범위의 쌍은 음성으로 둔다. Precision은 TP/(TP+FP), Recall은 TP/(TP+FN), F1은 두 지표의 조화 평균이다. 오병합률은 FP/(TP+FP), 미병합률은 FN/(TP+FN)이다. [Binette 외, How to Evaluate Entity Resolution Systems](https://arxiv.org/abs/2404.05622)

`security-engine/`에서 다음 명령을 실행하면 사례별 TP·FP·FN·TN과 전체 성능을 JSON으로 출력한다. 시간은 워밍업 뒤 교대로 실행한 전체 배치의 중앙값을 보고한다. 양쪽 타이머에 스냅샷 조회, 알고리즘 실행, 평가용 쌍 생성이 포함된다. 합성 이력 적재와 지표 집계는 타이머 밖에서 수행한다.

```bash
uv run python scripts/evaluate_phase64.py --repeats 21
```

[독립 합성 데이터](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/security-engine/scripts/phase64_evaluation_cases.json) · [평가 스크립트](https://github.com/bboongdadak/n2sf-security-dev/blob/96d759cf520b8dd9c9adf7a5940bbfb88907af21/security-engine/scripts/evaluate_phase64.py)

### 결과

독립 사례 24개에 초점 개체 52개와 평가 쌍 32개를 포함했다. Python 3.12.16과 Intel Core i5-1335U에서 두 방식씩 21회 측정했다.

| 방식 | TP / FP / FN / TN | Precision | Recall | F1 | 오병합률 | 미병합률 | 배치 중앙값 / 사례당 환산 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 이름 일치 | 7 / 15 / 6 / 4 | 31.8% | 53.8% | 40.0% | 68.2% | 46.2% | 2.817 ms / 0.117 ms |
| 제안 방식 | 10 / 0 / 3 / 19 | 100.0% | 76.9% | 87.0% | 0.0% | 23.1% | 20.274 ms / 0.845 ms |

세 미병합은 검증 식별자가 없는 동명 정답, 발급자 미확인 코드만 공유하는 정답, 직접 근거가 빠진 연쇄 후보 그룹에 들어간 정답에서 각각 한 쌍씩 발생했다. 결과는 합성 이력의 개체 식별 성능이다. 실제 자연어 추출 품질, 발급 자료의 오류나 노후화, 운영 데이터에서의 성능은 별도 검증이 필요하다.

### 독립 검토

Reviewer는 관계·근거의 확장량, 긴 이름이 검사에서 빠질 때의 커버리지, 공유 모델의 근거 검증, 대기 후보 취소와 최종 이력 확인 사이의 경합을 확인했다. Developer는 확장 한도와 상태 코드, 원본 참조 검증, 결합된 대기·토큰 유효성 확인을 추가했다. 기존 공개 모델 목록 검사는 새 모델을 포함하도록 갱신했다.

Reviewer는 수정 후 단위 테스트와 평가를 다시 실행했다. 같은 검증 키를 공유하는 세 번째 개체의 상반된 관계가 그룹 전체를 보류시키고, 최종 확인 직전에 대기 후보를 차단하면 이력 버전이 같아도 임시 평가가 무효화되는 것을 별도로 확인했다.
