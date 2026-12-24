# N2SF 실행 방법

## 1. 실행 환경

- Windows + WSL 2 (Ubuntu) / Local Mode는 Ubuntu에서도 실행 가능
- Python 3.12, uv, Ollama
- Browser Mode에서는 Windows에 Google Chrome과 Python 3.10 이상이 필요합니다. WSL의 Python과 별도로 확인합니다.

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

이미 다른 Ollama 모델이 설치돼 있다면 해당 터미널에서 `LLM_MODEL`을 지정한 후 진단과 실행을 진행합니다. 예를 들어 `qwen3:14b`를 쓰는 환경에서는 `export LLM_MODEL=qwen3:14b`를 먼저 실행합니다.

## 3. Browser Mode

### 3.1. 관리자 등록과 실행 준비

Browser Mode에서 처음 한 번, 기존 버전에서는 업데이트 후 한 번 실행합니다. 전용 Chrome을 먼저 종료하세요.

```bash
python3 n2sf.py setup-dlp
python3 n2sf.py dashboard-admin --user admin
python3 n2sf.py register-pc --name "시연 담당자" --department "장학복지팀"
```

- `setup-dlp`는 엔진 가상 환경에 원문 보관과 첨부 분석 도구를 설치합니다. 최초 설치에는 인터넷이 필요합니다. Ubuntu 24.04에서 컴파일 도구가 없으면 `sudo apt install git build-essential util-linux zlib1g-dev libjpeg-dev`를 먼저 실행합니다.
- `dashboard-admin`은 관제 계정을 등록합니다. 비밀번호는 12자 이상 256자 이하입니다. 변경할 때는 같은 명령으로 기존 비밀번호를 먼저 확인합니다. **분실하면 보관된 원문을 복구할 수 없습니다.** 기본 비밀번호는 없습니다.
- `register-pc`는 현재 설치에 부서와 배정자를 연결합니다. 대시보드 비밀번호가 필요합니다. 배정자가 바뀌면 명령을 다시 실행합니다. 이전 기록은 당시 배정자로 남습니다. PC 배정 정보만으로 실제 입력자 본인을 인증할 수는 없습니다.

관리자가 로그인을 위해 검사를 중지하려면 **최초 1회** WSL에서 다음 명령으로 비밀번호를 등록합니다. 이전 버전이 실행 중이면 시연용 Chrome을 닫고 터미널에서 종료를 확인한 후 시작하세요.

```bash
python3 n2sf.py admin-password
```

15자 이상 128자 이하로 입력합니다. 입력한 문자는 표시되지 않습니다. 비밀번호 변경에도 같은 명령을 사용하며 기존 비밀번호를 먼저 확인합니다. 미등록 시 검사 중지가 거절됩니다. 비밀번호를 명령 인수나 코드에 넣지 마세요.

이후 시연을 시작합니다.

```bash
python3 n2sf.py browser --demo
```

합성 데이터 시험, 임시 인증서와 Windows 연결 프로그램 등록, 전용 프로필 재사용에 동의하시면 `y`를 입력합니다. 보안 엔진, 프록시, 대시보드 및 시연용 Chrome이 자동으로 실행됩니다.

HTTPS 검사를 위한 프로젝트 전용 CA는 Windows의 현재 사용자 인증서 저장소(`Cert:\CurrentUser\Root`)에 임시 등록됩니다. 별도의 수동 설치는 필요하지 않습니다. 등록 시 출력되는 인증서 지문(thumbprint)은 종료 후 확인에 사용합니다.

### 3.2. 전용 Chrome에서 상시 보호 시작

1. 첫 실행과 재실행 모두 [시작 탭](http://127.0.0.1:28881/start)이 열립니다. 검사 확장과 프록시가 연결되면 같은 탭에서 ChatGPT로 자동 이동합니다. `[READY]`는 서버 준비, `[PROTECTED]`는 보호 연결 확인을 뜻합니다.
2. 연결 준비 화면이 계속 보이면 시작 탭을 그대로 두고 **시연용 Chrome의 새 탭**에서 `chrome://extensions/`를 엽니다. **N2SF Browser Session**이 이미 있으면 사용 설정과 확장 새로고침을 확인합니다.
3. 확장이 없으면 개발자 모드를 켜고 **압축해제된 확장 프로그램을 로드합니다**를 눌러 터미널의 `[ACTION]`에 표시된 `SessionExtension` 폴더 하나만 선택합니다. 이후 실행에도 같은 전용 프로필 `Chrome-Protected`를 사용합니다.
4. 시작 탭으로 돌아갑니다. ChatGPT 로그인이 필요하면 아래 절차를 따릅니다. [관리자 화면](http://127.0.0.1:28883/)은 별도 탭에서 열고 `dashboard-admin`으로 등록한 계정을 사용합니다.

#### 관리자가 ChatGPT에 로그인할 때

1. 시연용 Chrome의 **N2SF Browser Session** 팝업에 `admin-password`로 등록한 별도 비밀번호를 입력하고 **검사 3분 중지**를 누릅니다.
2. **검사 일시 중지**와 남은 시간을 확인한 뒤 ChatGPT 탭에서 로그인합니다. 팝업을 닫아도 시간은 흐릅니다.
3. 팝업에서 같은 비밀번호를 다시 입력하고 **검사 다시 시작**을 누릅니다. **보호 중**을 확인한 뒤 새 채팅을 엽니다.

**주의**  중지 중에는 시연용 Chrome의 모든 ChatGPT 탭에서 질문과 첨부도 검사 없이 전송될 수 있습니다. 관리자가 직접 로그인하는 동안에만 사용하세요. 전환하면 현재 연결과 이전 전송 승인이 폐기됩니다. 로그인 작업이 남아 있어도 180초가 지나면 보호가 자동 복구됩니다. 비밀번호를 연속 5회 틀리면 실행 중인 서버가 60초간 수동 전환을 제한합니다.

| 상태 | 시연용 Chrome의 ChatGPT 연결 | 대시보드 |
|---|---|---|
| 시작 후 첫 연결 대기 | 처음부터 차단 | 60초 동안 미연결 시 경보 |
| 경로 검증 성공 | 3초마다 확인합니다. 질문은 전송 전 판정을 받습니다. | 기존 경보를 복구 처리 |
| 관리자가 검사 중지 | 연결 감시는 유지합니다. 최대 3분간 `chatgpt.com:443`과의 암호화된 통신을 검사 없이 중계합니다. | 중지와 복구 시각을 기록합니다. 이때 질문과 첨부는 확인할 수 없습니다. |
| 확장 또는 Windows 연결 종료 | 즉시 기존 연결을 닫고 새 연결과 기존 전송 승인을 막습니다. | 연결 단절이 15초 지속되면 경보 |
| 연결은 유지되지만 신호 누락 | 마지막 정상 신호 후 6초에 차단 | 마지막 정상 신호 후 15초에 경보 |
| 프록시 경로 확인 실패 보고 | 즉시 차단 | 즉시 경보 |

[Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)은 Chrome 확장과 Windows 프로그램을 연결합니다. 실행기가 시연 중에만 `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.n2sf.session`에 [Windows 프로그램](browser-mode/windows/session_host.py)을 등록합니다. Chrome이 등록된 프로그램을 실행합니다. 이 프로그램은 승인된 확장의 상태와 경로 확인 결과를 전달합니다. [WSL 프록시](browser-mode/protection_gateway.py)가 연결 차단과 복구를 담당합니다. 별도 Windows 서비스 설치나 실행 명령은 없습니다.

비밀번호 검증은 [WSL의 관리 모듈](browser-mode/admin_password.py)이 수행합니다. 확장 팝업에서 보낸 비밀번호는 Native Messaging과 로컬 연결로 전달합니다. WSL의 사용자 전용 상태 폴더에 등록할 때마다 새로 만든 무작위 값과 [PBKDF2-HMAC-SHA256 검증값](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2)만 저장합니다. 이 시연은 관리자만 WSL과 로컬 설정 파일을 관리하는 환경을 가정합니다. 같은 운영체제 계정에서 파일이나 코드를 임의로 바꿀 수 있는 사용자를 통제하려면 별도 운영체제 권한 관리가 필요합니다.

#### 보호 상태의 인증 요청

[인증 사전 필터](browser-mode/auth_routes.py)는 로그인 화면, 세션 조회, 정해진 형식의 로그인 및 로그아웃 요청, 인증 후 복귀를 처리합니다. 허용된 인증 요청에는 분석 모델을 호출하지 않습니다. 질문이나 임의의 필드가 추가된 양식은 보류합니다. 별도 인증 사이트인 `auth.openai.com`에는 브라우저가 직접 연결합니다. 관리자 중지 중에는 이 필터를 거치지 않으며 로그인 요청 경로나 본문을 기록하지 않습니다.

Google 로그인은 두 단계를 따로 검사합니다. 두 단계 모두 ChatGPT에서 시작한 요청이어야 합니다.

| 단계 | 요청 | 프록시가 확인하는 내용 |
|---|---|---|
| 버튼 클릭 | `GET /auth/login_with` | 사용자가 시작한 본문 없는 페이지 이동인지 확인합니다. 복귀 주소와 기기 식별자 등 주소 옵션 6개를 검사합니다. |
| 중간 화면의 인증 요청 | `POST /api/auth/signin/openai` | Google 로그인용 주소 옵션 5개와 양식 본문을 별도로 검사합니다. 이 요청에는 첫 단계의 기기 식별자가 없습니다. |

다른 출처, 외부 복귀 주소, 중복 키, 추가 문구가 있으면 보류합니다. `login_social_unverified`는 첫 단계의 요청 조건 불일치, `login_start_unverified`는 로그인 시작 요청의 조건 불일치, `auth_form_rejected`는 양식 오류, `login_route_unrecognized`는 미등록 인증 경로를 뜻합니다.

로그인 전 쿠키 설정은 `POST /unauth-mweb/privacy`로 저장됩니다. 프록시는 ChatGPT에서 보낸 정해진 형식의 양식만 그대로 전달합니다. 사용자의 선택을 대신하거나 변경하지 않습니다. 추가 필드, 중복 항목, 외부 복귀 주소가 있으면 전송을 보류합니다.

진단이 필요하면 실행할 때 `--route-diagnostics`를 붙입니다. 별도 WSL 터미널에서 `python3 n2sf.py browser-log --login`으로 로그인과 쿠키 설정의 전송 결과 및 HTTP 상태를 확인합니다. `전송 안 됨`은 프록시에서 보류한 경우입니다. `외부 응답 완료`는 요청을 전달하고 응답을 받은 경우입니다. 인증 코드, 쿠키, 양식 값은 진단에 남기지 않습니다. 별도 인증 사이트의 직접 통신은 이 기록에 포함되지 않습니다.

질문이 `ALLOW`인데도 화면에 오류가 뜨면 `python3 n2sf.py browser-log`에서 전송 준비와 질문 제출 결과를 따로 확인합니다. `--route-diagnostics`로 실행했을 때 요청 형식이 거절되면 `conversation-schema.jsonl`에 필드 이름, 자료형, 배열 길이와 식별자 형식을 기록합니다. 질문 원문과 설정값은 이 파일에 저장하지 않습니다.

실행기가 [PAC](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md)로 대상 주소를 고정합니다. PAC는 주소별로 사용할 프록시를 선택하는 규칙입니다. `chatgpt.com`과 하위 주소는 이 경로를 거칩니다. 실제 검사를 지원하는 목적지는 `chatgpt.com:443`입니다. 하위 주소에는 연결을 허용하지 않습니다. 다른 서비스와 일반 Chrome, 다른 브라우저에는 적용하지 않습니다. 조직 전체 강제 적용에는 [관리 정책](https://chromeenterprise.google/policies/proxy-settings/)과 네트워크 통제가 추가로 필요합니다.

### 3.3. 동작 확인

같은 채팅에서 아래 합성 문장을 순서대로 입력합니다. 후속 질문은 같은 PC 배정자의 같은 대화에서 프록시가 HTTP 2xx 응답 완료를 확인한 본문만 참조합니다. 마스킹한 경우에는 승인된 교체본을 사용합니다. 전송 결과가 불확실하면 후속 질문을 보류합니다.

| 기대 판정 | 입력 문장 |
| --- | --- |
| ALLOW | 대구대학교는 학사정보관리시스템을 운영한다. |
| MASK | 대구대학교는 자료보관시스템을 운영한다. 솔바람장치의 IP 주소는 192.0.2.99이다. |
| BLOCK | 학사정보관리시스템의 점검 일정은 2041년 3월 17일이다. |
| HOLD | 대구대학교의 새로운 내부 업무 지침이 변경될 예정이다. |

BLOCK은 첫 번째 문장과의 정보 결합 위험을 확인하는 시험입니다. 실제 분석 결과와 이전 전송 이력에 따라 기대 판정과 다를 수 있습니다.

#### 첨부를 포함한 질문

1. ChatGPT 입력창의 **파일 검사** 또는 **폴더 검사**로 가상 자료를 선택하고 질문을 입력합니다. 원본 파일 직접 업로드와 실시간 마이크 입력은 차단됩니다.
2. 보내기를 누르면 WSL에서 내용을 추출합니다. 질문, 첨부 상대 경로와 추출문을 하나의 입력으로 묶어 보안 엔진이 검사합니다.
3. 허용되거나 마스킹 후 승인되면 전송할 텍스트가 입력창에 나타납니다. **파일명과 상대 경로도 이 텍스트에 포함됩니다.** 내용을 확인하고 45초 안에 다시 보내세요. 원본 파일은 외부 AI로 보내지 않습니다.

| 종류 | 처리 방식 |
|---|---|
| 문서 | [JDoc](https://github.com/kiju7/JDoc/tree/v1.7.0)으로 HWP, HWPX, DOC, DOCX, XLS, XLSX, PPT, PPTX, PDF를 읽습니다. TXT, CSV, MD는 UTF-8 또는 CP949로 해석합니다. |
| 녹음 | [faster-whisper](https://github.com/SYSTRAN/faster-whisper)의 다국어 small 모델이 MP3, WAV, OGG, FLAC, M4A, AAC 음성의 언어를 자동으로 감지하고 글로 옮깁니다. |
| 동영상 | [FFmpeg](https://ffmpeg.org/ffmpeg.html)로 MP4, MOV, MKV, WebM에서 음성 및 텍스트 자막을 분리합니다. 영상 속 글자, 인물과 장면은 분석하지 않습니다. |

한 요청에서 최대 5개, 합계 12 MiB, 파일당 음성 180초, 경로를 포함한 최종 입력 8,192자까지 처리합니다. 추출 실패, 초과 또는 복수 음성 트랙 등 지원 범위를 벗어나면 전송을 중단합니다. 스캔 이미지의 글자 인식과 악성 파일 검사는 지원하지 않습니다.

#### 관리자 화면과 원문 보관

[관리자 화면](http://127.0.0.1:28883/)은 현재 설치에서만 열립니다. 로그인은 30분간 유효합니다. 실시간 한국 시각은 1초마다, 요청 목록은 5초마다 갱신합니다.

| 확인할 내용 | 위치 |
|---|---|
| 날짜, 부서, 배정자, PC, 요청 ID, 첨부 여부와 판정 | 전체 현황에서 검색하고 요청 행을 선택합니다. 같은 행을 다시 선택하면 상세 정보가 닫힙니다. |
| 제출한 문장, 파일명, 상대 경로, 추출문 | 상세 화면에서 원문 열람 사유를 입력합니다. 60초 뒤 내용이 숨겨집니다. 관리자, 열람 시각과 사유를 기록합니다. |
| 등급 근거, 결합된 이전 요청, 마스킹과 보류 이유 | 전체 현황의 요청 상세에서 분류 근거를 확인합니다. 정보결합 위험 탐색에서 이전 요청을 확인하고 보안 이벤트에서 차단, 마스킹, 보류 사유와 확장 경보를 확인합니다. |
| 실제 외부 전송 | 판정과 별도로 프록시의 응답 시각과 HTTP 상태를 확인합니다. 허용 판정만으로 전송 성공을 뜻하지는 않습니다. |

보호 중 사전 검사에 접수된 원문은 네 판정 모두 WSL의 `~/.local/state/n2sf-browser/` 아래 해당 설치의 `audit.sqlite3`에 암호화해 보관합니다. 첨부 원본 파일은 처리 후 삭제합니다. 마스킹본을 원문으로 기록하지 않습니다. 정보결합 분석에 필요한 전송 이력은 별도로 암호화합니다. 이전 버전의 누락 원문, 직접 차단된 원본 업로드, 검사 중지 중의 내용은 복구할 수 없습니다. 보관 기한 자동 삭제와 여러 PC의 중앙 수집은 아직 지원하지 않습니다. 가상 데이터만 사용하세요.

경보 시험은 시연용 Chrome의 `chrome://extensions/`에서 확장 자체를 끄고 15초 후 로그인된 대시보드에서 확인합니다. 팝업의 관리자 중지는 경보를 발생시키지 않습니다. 확장 삭제, Chrome 설정에서 사용 중지, 연결 프로그램 종료는 모두 `extension_signal_lost`로 기록됩니다. 다시 활성화하면 경로를 확인한 후 보호를 복구합니다. 경보음은 대시보드를 한 번 클릭한 뒤 사용할 수 있습니다. [최근 경보 30건](http://127.0.0.1:28883/api/console/protection)에는 질문 본문이 없습니다.

### 3.4. 종료 및 인증서 제거

시연용 Chrome을 닫거나 실행 터미널에서 `Ctrl+C`를 누르면 서비스, Windows 연결 프로그램 등록과 임시 CA를 정리합니다. 전용 프로필은 유지합니다. 명시적으로 종료하려면 다음 명령을 실행합니다.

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
| `python3 n2sf.py browser-log --admin` | 서버에 도착한 최근 30건의 검사 중지와 재개 요청을 한국 시각으로 확인합니다. 비밀번호는 기록하지 않습니다. |
| `python3 n2sf.py browser --demo --hybrid` | Browser Mode 의미 기반 결합 추론 추가 |
| `python3 n2sf.py local --hybrid` | Local Mode 의미 기반 결합 추론 추가 |
| `python3 n2sf.py verify` | 회귀 테스트 (JS 시험은 Node.js 필요) |

## 주의 사항

- Browser Mode와 Local Mode는 동시에 실행하지 않습니다.
- 합성 데이터 기반 연구용 MVP이므로 실제 민감정보를 입력하지 않습니다. 모든 외부 전송 경로에 대한 DLP가 검증된 것은 아닙니다.
- 인증서, 세션 토큰(`session.json` 등), 실행 DB, 로그 및 가상환경은 Git에 업로드하지 않습니다.
