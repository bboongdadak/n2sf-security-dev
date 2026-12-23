# N2SF 정보 결합 엔진

Ubuntu에서 단독 CLI와 결합 테스트는 Python 3.10 또는 3.12로 실행할 수 있다. 전체 저장소의 패키지 설치에는 기존 요구사항인 Python 3.12를 사용한다. 저장소 루트 또는 ZIP을 푼 폴더에서 실행한다. 이 검사 도구는 Python 표준 라이브러리만 사용한다.

## 터미널 검사

| 실행 명령 | 동작 |
| --- | --- |
| `python3 -B scripts/combination_engine.py --check --demo` | 저장된 합성 예시와 A/B 응답을 재생한다. 키와 장부가 필요 없다. |
| `python3 -B scripts/combination_engine.py --check --estimate` | 입력한 문장의 예약액과 기존 장부 잔액을 확인한다. 외부 전송은 없다. |
| `python3 -B scripts/combination_engine.py --check` | 2~128개 문장을 모두 입력한 뒤 유료 API로 검토한다. |
| `python3 -B scripts/combination_engine.py --check --detail` | 같은 유료 검사에서 원문 근거와 문장별 판단을 펼쳐 본다. |

기본 결과는 최종 정책, 결합으로 확인된 보호 정보, 개별 문장 순서로 표시한다. 같은 결과는 묶어서 표시한다. `--demo`에도 `--detail`을 붙일 수 있다. `NO_COLOR=1`로 색상을 끌 수 있다.

### API 키

실행한 프로세스의 `OPENAI_API_KEY`를 먼저 사용한다. 변수가 설정되지 않은 경우만 기존 `~/.config/n2sf/openai.key` 파일을 읽는다. 빈 변수를 설정하면 인증 오류로 중단한다. 엔진은 .env 파일을 읽지 않는다.

기존 키 파일을 쓰는 경우 바로 실행하면 된다. Bash에서 한 번만 키를 전달하려면 다음 명령을 사용한다.

```bash
(
  read -rsp 'OpenAI API 키 입력: ' OPENAI_API_KEY || exit 1
  printf '\n'
  export OPENAI_API_KEY
  python3 -B scripts/combination_engine.py --check
)
```

### 사용량 장부

- 기존 사용자는 `~/.local/state/n2sf-general-live/ledger.json`의 누적 금액과 횟수를 이어 쓴다.
- 장부 폴더가 없는 팀원은 첫 유료 검사에서 키 설정을 확인한 뒤 개인 장부를 자동으로 생성한다. `--demo`와 `--estimate`는 파일을 생성하지 않는다.
- 장부 폴더가 있는데 파일이 사라졌거나 손상되면 중단한다. 사용하던 환경을 옮길 때는 유료 검사 전에 기존 장부 폴더를 복원해야 한다.
- 기존 한도는 로컬 사용자별 10달러와 300회다. 같은 키를 사용해도 다른 PC의 사용량은 합산되지 않는다. 장부는 저장소에 포함하지 않는다.

예약액은 기존 장부 단가로 계산한 추정치이며 실제 청구액과 다를 수 있다.

### 검사 범위

합성 문장만 사용한다. 입력 전체를 가상 이력으로 간주하며 분류 결과가 BLOCK인 문장도 유료 검사에서는 검토용 외부 API로 전송된다. 실제 개인정보나 비밀, 내부 문서를 입력하지 않는다. 운영 전송이나 이력 저장은 수행하지 않는다.

- `gpt-6.3-astra` medium에 같은 원문을 최대 두 번 보낸다. A는 시간순으로 추적하고 B는 역순으로 대조한다. 각 요청은 상대 응답을 받지 않는다.
- 문장별 분류 후 두 응답의 인물, 항목, 값, 효력과 원문 위치를 검증한다. 등급은 대학 기준 v0.4를 적용한다. C*는 강화 후보로만 표시한다.
- 개별 O는 허용, S와 C는 차단, 미확정은 보류한다. 결합 검사는 보호 대상을 찾지 못해도 공개를 보장하지 않는다. 두 검토가 같은 의미를 잘못 해석할 가능성은 남아 있다.
- 검사 완료 시 종료 코드는 0이다. 차단과 보류도 정상적인 검사 결과다. 검사 오류는 1, 인자 오류는 2, 입력 중단은 130이다.

## 코드 위치

`stack/security-engine/src/security_engine/engines/combination/` 아래에 엔진이 있다.

| 파일 | 역할 |
| --- | --- |
| `engine.py`, `evidence.py` | 결합 판단, 근거 대조, 응답 검증 |
| `policy.py`, `v04_*` | 문장별 분류와 기존 기준표 |
| `prompts.py` | 두 검토용 지시문과 입력 구성 |
| `live.py`, `ledger.py`, `codec.py` | API 호출, 예산 관리, JSON 검증 |

`scripts/combination_engine.py`가 터미널 입출력을 담당한다. 엔진을 불러오는 것만으로 API가 실행되지 않는다. 소스 폴더를 옮길 때는 v04 JSON 파일 두 개도 함께 유지한다. 휠을 만들 때는 해당 파일을 패키지 데이터에 포함해야 한다.

## 로컬 테스트

```bash
python3 -B -m unittest discover -s stack/security-engine/tests/combination
```

테스트는 저장된 합성 응답과 임시 장부, 모의 HTTP 요청을 사용한다. 실제 키와 장부를 사용하지 않는다.
