# Paseo A1 MCP

<p align="center">
  <img src="assets/logo/A1-hybrid-bookman.svg" width="128" alt="A1 for Paseo 로고: 어두운 둥근 사각형 위의 크림색 A1과 빨간 Bookman 부제. 비공식 커뮤니티 표식이며 Paseo 공식 로고가 아님.">
</p>

[English](README.md) | 한국어

Paseo A1 MCP는 **비공식, 에이전트 우선(agent-first) Paseo MCP 게이트웨이**다. Paseo 프로젝트와 무관하며 승인·보증을 받지 않았고, Paseo에 내장된 MCP 서버와도 별개다.

**에이전트 우선**은 주 사용자가 터미널 앞의 사람이 아니라 OAuth로 연결된 AI 비서(Claude, ChatGPT 등의 커넥터)라는 뜻이다. 하나의 커넥터로 하나 이상의 Paseo 호스트를 다루며, 작업을 넘기고 결과를 믿을 수 있게 확인하는 데 맞춘 도구를 제공한다.

- 하나의 HTTPS 엔드포인트와 소유자가 승인한 OAuth 2.1 연결(DCR, PKCE S256)로 Paseo 데몬을 다룬다. 각 도구는 호스트를 가리키는 `target`을 받는다.
- `create_task`, `send_followup`으로 작업을 넘긴다. 재시도는 `request_id`로 멱등이며 전달 성공과 작업 성공을 구분해 보고한다.
- 정확한 턴 추적: `watch_turn`, `get_watch`, `get_turn`, 그리고 OpenAI actor용 웹훅 이벤트. 해당 턴의 실시간 완료를 관찰했을 때만 `completed`이고, 그렇지 않으면 `unknown`이다. [턴 결과 복구 한계](docs/turn-receipt.md)를 본다.
- Paseo가 이미 workspace에서 추적하는 PR·CI 상태 조회(`get_change_request`)와, OpenAI actor가 명시적으로 opt-in하는 `paseo.change_request.<target>` 이벤트. 별도 forge 폴러는 없다. [범위와 한계](docs/gateway.md#pull-request-and-ci-state)를 본다.
- 프로젝트·워크스페이스·스레드·모델·프로필·사용량 조회, 터미널과 워크스페이스 스크립트 제어, 권한 응답.
- 선택 사항인 별도 OAuth 발급 서버: 로그인은 작은 공개 호스트에서 처리하고, 각 게이트웨이는 대상이 고정된 단기 토큰을 검증만 한다([분리 배포](docs/split-issuer.md)).
- 선택 사항인 두 번째 기기: 다른 호스트의 워커를 mTLS로 연결할 수 있다([설치와 설정](docs/install.md#optional-worker-on-a-second-machine)).

> **보안 주의.** 도구는 설정된 모든 데몬에서 에이전트 시작, 터미널·스크립트 실행, 권한 응답, 에이전트 종료를 할 수 있다. OAuth 동의 화면을 승인할 수 있는 사람은 모두 이를 쓸 수 있고 프로젝트별 허용 목록은 없다. TLS 뒤에서만 노출하고 소유자 암호를 비밀로 유지하며, 배포 전에 [게이트웨이 참조](docs/gateway.md)를 읽는다.

## 요구 사항

- Node.js 22 이상.
- loopback(`127.0.0.1`)으로 접근할 수 있고 고정된 `@getpaseo/client` 0.21.6과 호환되는 로컬 Paseo 데몬.
- **원격 OAuth 커넥터(Claude, ChatGPT/OpenAI)용 공개 HTTPS 호스트 이름** (예: `https://a1.example.com`). 게이트웨이는 loopback HTTP(`127.0.0.1:9477`)에서만 대기하며, 원격 OAuth 연결에는 앞단에 TLS 리버스 프록시(HTTPS)가 반드시 필요하다.

## 단일 호스트 빠른 시작

npm에 [`paseo-a1-mcp`](https://www.npmjs.com/package/paseo-a1-mcp) 릴리스가 올라와 있으면 `a1` 명령을 바로 설치하고 2단계(설정 초기화)로 넘어갈 수 있다. 먼저 `command -v a1`로 이름 충돌을 확인하고 `--force`는 쓰지 않는다.

```sh
npm install -g --ignore-scripts paseo-a1-mcp
```

릴리스가 없거나 현재 소스를 실행하려면 저장소를 받아 로컬에서 의존성을 설치한다.

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify   # 모의 데몬만 사용한다. 실제 Paseo 데몬이나 서비스를 건드리지 않는다.
```

### 1. `a1` 안전 실행 및 선택적 로컬 설치

`package.json`은 `"bin": { "a1": "bin/a1.js" }`로 `a1` 명령을 제공한다.

- **전역 설치 없이 안전하게 실행(기존 `PATH`를 건드리지 않음):**
  - 저장소 안에서: `npx --no-install a1 …` (또는 `npm exec --no -- a1 …`)
  - 임의 디렉터리에서: `/path/to/paseo-a1-mcp/bin/a1.js …`
- **선택적으로 `PATH`에 `a1` 설치(명령 이름 충돌을 먼저 확인):**
  ```sh
  command -v a1   # macOS/Linux (Windows PowerShell: Get-Command a1)
  ```
  - 기존 `a1` 명령이 없을 때만 로컬 checkout에서 스크립트 없이 설치한다(`--force` 금지):
    ```sh
    npm install -g --ignore-scripts .
    ```
  - 이미 다른 `a1` 프로그램이 있으면 **`--force`로 덮어쓰지 않는다.** `/path/to/paseo-a1-mcp/bin/a1.js`를 직접 호출하거나, 격리된 prefix에 설치(`npm install -g --ignore-scripts --prefix "$HOME/.local/share/paseo-a1" .`)하거나, 다른 이름의 셸 alias를 사용한다.

### 2. 한 대 초기화 및 게이트웨이 기동

로컬 Paseo 데몬이 `127.0.0.1:6767`에서 실행 중일 때:

```sh
a1 init
a1 gateway
```

(전역 설치 없이 저장소 안에서는 `npx --no-install a1 init`, `npx --no-install a1 gateway`로 동일하게 실행할 수 있다.)

- `a1 init`은 로컬 데몬의 `serverId`를 자동 조회하고, 공개 HTTPS `issuer`와 소유자 암호(화면 비표시 입력; stdout·로그·평문 파일에 남기지 않음)를 받아 Git 저장소 밖의 비공개 OS 설정 디렉터리(`0700`)에 `gateway.json`, `targets.json`, `owner.hash`(`0600`)를 만든다. 현재 작업 디렉터리에 우발적으로 쓰거나 기존 파일을 덮어쓰지 않는다.
- `a1 gateway`는 **어느 작업 디렉터리에서나** 기본 설정 디렉터리로 실행되며, `--config-dir <dir>` 또는 `PASEO_A1_CONFIG_DIR`로 경로를 지정할 수 있다.
- **원격 비서 연결 전 필수 단계:** `http://127.0.0.1:9477` 앞단에 `issuer`와 일치하는 TLS 리버스 프록시(HTTPS)를 둔 뒤, 비서 앱에서 `<issuer>/mcp` 커넥터를 추가하고 소유자 암호로 승인한다.

TLS 리버스 프록시, 서비스 등록(`systemd` / `LaunchAgent`), 기존 수동 실행(`node src/gateway/server.js gateway|worker`), 두 번째 장비 mTLS 워커(`a1 worker`)는 [설치와 설정](docs/install.md)을 본다.

### 선택: 별도 OAuth 발급 서버

기본값에서는 게이트웨이가 로그인과 토큰 발급을 직접 처리하며, 그대로 쓰면 달라지는 것은 없다. 로그인을 다른 호스트에 두거나 여러 게이트웨이가 한 로그인 서버를 함께 쓰게 하려면, 그 호스트에서 `a1 issuer`를 실행하고 게이트웨이의 `gateway.json`에서 `auth.mode`를 `"external"`로 설정한다.

- 발급 서버는 소유자 암호 해시와 서명 키를 보관하며 Paseo 데몬과 통신하지 않는다.
- 게이트웨이는 둘 다 갖지 않는다. 요청마다 토큰의 서명, 발급자, 대상(자신의 `/mcp` URL), 만료, 권한 범위(`a1:read`, `a1:write`)를 검사한다.
- 게이트웨이는 리버스 프록시나 이름 있는 터널을 통해 `https://a1.example.com/mcp`로 직접 공개하거나, 나가는 연결만 쓰는 터널로 연결할 수 있다.

설정 방법, 예시 파일, 확인 절차는 [분리 배포](docs/split-issuer.md)에 있다.

## 문서

- [설치와 설정](docs/install.md) (영어): CLI 옵션, 안전한 로컬 설치·충돌 회피, TLS 리버스 프록시, 서비스 등록, 수동 설정 파일, 선택적 두 번째 장비 워커, 검증 범위
- [게이트웨이 참조](docs/gateway.md) (영어): 인증, 도구, 스레드 감시, 중지 절차
- [분리 배포](docs/split-issuer.md) (영어): 별도 OAuth 발급 서버(`a1 issuer`), 검증 전용 게이트웨이, HTTPS 직접 공개 또는 터널, 권한 범위, 확인과 폐기 절차
- [턴 결과 복구 한계](docs/turn-receipt.md) (영어)
- 배포 예시는 [`deploy/`](deploy)와 [`examples/`](examples)에 있으며 자리표시자 이름과 문서용 예약 주소만 쓴다.

## 상태

1.0 이전이다. 도구 이름, 설정 파일, 상태 배치가 마이너 버전 사이에 바뀔 수 있다. 배포 설정·인증서·암호·토큰은 저장소 밖에 둔다.

## 라이선스

[MIT](LICENSE). 서드파티 의존성은 각자의 라이선스를 따른다.

### 워크스페이스 레이블

데몬이 workspace labels, creation lifecycle, entity metadata를 지원하면 `create_task`는 새 worktree 워크스페이스에 인증된 actor의 기본 레이블을 부착한다. 예약한 워크스페이스 ID와 생성별 metadata 표식이 일치하는 경우에만 적용하며, 기존 워크스페이스·directory·확인 불가 결과는 건너뛴다. `workspace_label`은 전달 상태와 별도로 `applied`, `failed`, `unknown`, `skipped`, `unsupported`를 보고한다. 같은 이름이 catalog에 이미 있으면 기존 색을 보존하고 색 충돌을 결과에 표시한다. 레이블은 표시용이며 권한을 부여하지 않는다.

`list_workspaces`는 레이블을 표시하며 선택적인 `label`은 공백을 정규화하고 대소문자를 구분하지 않는 정확한 이름 필터다. 제한된 전체 스캔이 미완료이면 `truncated`를 표시하고, 데몬이 지원하지 않으면 레이블은 `null`이다.

`get_workspace_label_default`는 인증된 actor의 게이트웨이 전체 향후 기본값을 읽으며 target은 필요하지 않다. `set_workspace_label_default`에는 `name`, 지원되는 `color`, 고유한 `request_id`, 조회에서 받은 `expected_revision`이 필요하다. 오래된 revision은 거절하며 결과가 불확실하면 같은 입력과 request ID로 재시도한다. 기본값은 actor별로 저장되어 로컬과 원격 worker의 모든 target에서 공유되고 재시작 후 유지되며 이후 생성에만 적용된다. `gateway.json`의 `workspaceLabels`에 `dots`와 `claude`의 초기값을 지정할 수 있고 저장된 변경이 우선한다. 중단으로 `.lock` 디렉터리가 남으면 쓰기가 차단되며, 운영자가 쓰기 프로세스가 없음을 확인한 뒤 해당 actor의 잠금을 제거해야 한다. 두 actor family는 인증된 연동을 나타내며 같은 family의 개별 비서를 구별하지 않는다.

게이트웨이는 mTLS로 연결된 호환 worker에 검증된 내부 기본값 snapshot을 전달한다. 레이블 기능 이전의 공식 구버전 worker(예: A1 0.5.0)에 연결된 경우에도 원격 작업 생성과 전달은 차단되지 않고 자동 레이블 없이 계속되며 `workspace_label`을 `unsupported`(`worker_unsupported_protocol`)로 보고한다(`list_workspaces`는 `labels: null`, `label` 필터는 `unsupported`). 호환되지 않는 중간 레이블 프로토콜을 노출하는 worker는 제출 전에 차단하며, snapshot 비지원 worker가 예기치 않게 레이블 결과를 반환하더라도 `applied`로 주장하지 않고 `unknown`(`worker_protocol_mismatch`)으로 명시한다. 구버전 gateway에서 새 worker로 보낸 요청은 자동 레이블 없이 계속된다(`skipped`, `unsupported_protocol`). 과거 target별 기본값 파일은 새 게이트웨이 전체 설정에 자동 병합되지 않으므로 게이트웨이 기본값을 한 번 설정한다.
