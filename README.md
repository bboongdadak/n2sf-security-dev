# N2SF 실행 방법

## 1. 실행 환경

- Windows + WSL 2 (Ubuntu) / Local Mode는 Ubuntu에서도 실행 가능
- Python 3.12, uv, Ollama
- Google Chrome (Browser Mode)

## 2. 설치

WSL 터미널에서 실행합니다.

```bash
git clone https://github.com/bboongdadak/n2sf-security-dev.git
cd n2sf-security-dev

python3 n2sf.py setup
ollama pull qwen3:4b-instruct-2507-q4_K_M
python3 n2sf.py doctor
```

Ollama가 실행 중이지 않다면 `sudo systemctl start ollama`로 시작합니다. systemd를 사용하지 않는 환경에서는 `ollama serve`를 실행합니다.

이후 모든 CLI 명령은 `n2sf.py`가 있는 프로젝트 루트에서 실행합니다.

## 3. Browser Mode

### 3.1. 실행 및 인증서 등록

```bash
python3 n2sf.py browser --demo
```

합성 데이터 시험 및 임시 CA 등록 안내를 확인하고 동의할 경우 `y`를 입력합니다. 보안 엔진, 프록시, 대시보드 및 시연용 Chrome이 자동으로 실행됩니다.

HTTPS 검사를 위한 프로젝트 전용 CA는 Windows의 현재 사용자 인증서 저장소(`Cert:\CurrentUser\Root`)에 임시 등록됩니다. 별도의 수동 설치는 필요하지 않습니다. 등록 시 출력되는 인증서 지문(thumbprint)은 종료 후 확인에 사용합니다.

### 3.2. 확장 프로그램 설치

1. 시연용 Chrome에서 `chrome://extensions`에 접속합니다.
2. 개발자 모드를 활성화하고 **압축해제된 확장 프로그램을 로드합니다**를 선택합니다.
3. 터미널의 `[ACTION]`에 출력된 `SessionExtension` 폴더를 선택합니다.
4. `N2SF Browser Session`을 확인하고, OFF 상태에서 ChatGPT에 로그인합니다.
5. 새 채팅을 열고 확장 프로그램을 ON으로 전환합니다.

> 프로젝트 내부의 원본 확장 폴더가 아닌 실행 시 생성된 세션 전용 폴더를 사용합니다. OFF 상태에서는 보안 검사가 적용되지 않습니다.

### 3.3. 동작 확인

같은 채팅에서 아래 합성 문장을 순서대로 입력합니다.

| 기대 판정 | 입력 문장 |
| --- | --- |
| ALLOW | 대구대학교는 학사정보관리시스템을 운영한다. |
| MASK | 대구대학교는 자료보관시스템을 운영한다. 솔바람장치의 IP 주소는 192.0.2.99이다. |
| BLOCK | 학사정보관리시스템의 점검 일정은 2041년 3월 17일이다. |
| HOLD | 대구대학교의 새로운 내부 업무 지침이 변경될 예정이다. |

BLOCK은 첫 번째 문장과의 정보 결합 위험을 확인하는 시험입니다. 실제 분석 결과와 이전 전송 이력에 따라 기대 판정과 다를 수 있습니다.

**대시보드:** [http://127.0.0.1:28883/](http://127.0.0.1:28883/)

정보 등급, 결합 위험, 마스킹 근거, 정책 판정 및 전송 상태를 확인할 수 있습니다.

### 3.4. 종료 및 인증서 제거

시연용 Chrome을 닫거나 실행 터미널에서 `Ctrl+C`를 누르면 서비스와 임시 CA를 정리합니다. 명시적으로 종료하려면 다음 명령을 실행합니다.

```bash
python3 n2sf.py stop
python3 n2sf.py status
```

Windows PowerShell에서 등록 시 출력된 인증서 지문으로 제거 여부를 확인할 수 있습니다.

```powershell
Test-Path -LiteralPath 'Cert:\CurrentUser\Root\<thumbprint>'
```

`<thumbprint>`를 실제 지문으로 교체합니다. `False`가 반환되면 해당 인증서가 제거된 상태입니다.

비정상 종료로 정리가 완료되지 않았다면 시연용 Chrome을 닫고 다음 명령을 실행합니다.

```bash
python3 n2sf.py recover
python3 n2sf.py status
```

강제 종료나 전원 차단 시에는 자동 제거가 보장되지 않으므로 인증서 상태를 확인합니다.

## 4. Local Mode

```bash
python3 n2sf.py local
```

같은 터미널의 `n2sf >` 입력창에서 분석 및 전송 판정을 시험합니다. 외부 ChatGPT 대신 로컬 수신기를 사용하므로 Chrome 확장 프로그램이나 Windows CA 등록은 필요하지 않습니다. `/exit` 또는 `Ctrl+C`로 종료합니다.

## 5. 추가 명령어

| 명령어 | 설명 |
| --- | --- |
| `python3 n2sf.py --help` | 명령어 및 옵션 확인 |
| `python3 n2sf.py browser --demo --hybrid` | Browser Mode 의미 기반 결합 추론 추가 |
| `python3 n2sf.py local --hybrid` | Local Mode 의미 기반 결합 추론 추가 |
| `python3 n2sf.py verify` | 회귀 테스트 (JS 시험은 Node.js 필요) |

## 주의 사항

- Browser Mode와 Local Mode는 동시에 실행하지 않습니다.
- 합성 데이터 기반 연구용 MVP이므로 실제 민감정보를 입력하지 않습니다. 모든 외부 전송 경로에 대한 DLP가 검증된 것은 아닙니다.
- 인증서, 세션 토큰(`ui-config.json` 등), 실행 DB, 로그 및 가상환경은 Git에 업로드하지 않습니다.
