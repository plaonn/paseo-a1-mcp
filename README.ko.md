# Paseo A1 MCP

[English](README.md) | 한국어

Paseo A1 MCP는 **비공식, 에이전트 우선(agent-first) Paseo MCP 게이트웨이**다. Paseo 프로젝트와 무관하며 승인·보증을 받지 않았고, Paseo에 내장된 MCP 서버와도 별개다.

**에이전트 우선**은 주 사용자가 터미널 앞의 사람이 아니라 OAuth로 연결된 AI 비서(Claude, ChatGPT 등의 커넥터)라는 뜻이다. 하나의 커넥터로 여러 Paseo 호스트를 다루며, 작업을 넘기고 결과를 믿을 수 있게 확인하는 데 맞춘 도구를 제공한다.

- 하나의 HTTPS 엔드포인트와 소유자가 승인한 OAuth 2.1 연결(DCR, PKCE S256)로 모든 Paseo 데몬을 다룬다. 각 도구는 호스트를 가리키는 `target`을 받는다.
- `create_task`, `send_followup`으로 작업을 넘긴다. 재시도는 `request_id`로 멱등이며 전달 성공과 작업 성공을 구분해 보고한다.
- 정확한 턴 추적: `watch_turn`, `get_watch`, `get_turn`, 그리고 OpenAI actor용 웹훅 이벤트. 해당 턴의 실시간 완료를 관찰했을 때만 `completed`이고, 그렇지 않으면 `unknown`이다. [턴 결과 복구 한계](docs/turn-receipt.md)를 본다.
- 프로젝트·워크스페이스·스레드·모델·프로필·사용량 조회, 터미널과 워크스페이스 스크립트 제어, 권한 응답.
- 선택 사항인 두 번째 기기: 다른 호스트의 워커를 mTLS로 연결해 게이트웨이 기기에 없는 데몬도 같은 커넥터로 쓴다.

> **보안 주의.** 도구는 설정된 모든 데몬에서 에이전트 시작, 터미널·스크립트 실행, 권한 응답, 에이전트 종료를 할 수 있다. OAuth 동의 화면을 승인할 수 있는 사람은 모두 이를 쓸 수 있고 프로젝트별 허용 목록은 없다. TLS 뒤에서만 노출하고 소유자 암호를 비밀로 유지하며, 배포 전에 [게이트웨이 참조](docs/gateway.md)를 읽는다.

## 요구 사항

- Node.js 22 이상.
- 이 프로세스가 loopback으로 접근할 수 있고 고정된 `@getpaseo/client` 0.21.6과 호환되는 Paseo 데몬 하나 이상.
- 커넥터용으로 게이트웨이로 프록시하는 공개 HTTPS 호스트 이름.

## 설치

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify   # 모의 데몬만 사용한다. 실제 Paseo 데몬이나 서비스를 건드리지 않는다.
```

이어서 [설치와 설정](docs/install.md)을 따른다. 실행 디렉터리(`gateway.json`, `targets.json`, `owner.hash`)를 만들고(템플릿은 [`examples/`](examples)) 실행한다.

```sh
node src/gateway/server.js gateway   # OAuth 게이트웨이
node src/gateway/server.js worker    # 선택: 데몬을 mTLS로 게이트웨이에 제공하는 워커
```

## 문서

- [설치와 설정](docs/install.md) (영어)
- [게이트웨이 참조](docs/gateway.md) (영어): 인증, 도구, 스레드 감시, 중지 절차
- [턴 결과 복구 한계](docs/turn-receipt.md) (영어)
- 배포 예시는 [`deploy/`](deploy)와 [`examples/`](examples)에 있으며 자리표시자 이름과 문서용 예약 주소만 쓴다.

## 상태

1.0 이전이다. 도구 이름, 설정 파일, 상태 배치가 마이너 버전 사이에 바뀔 수 있다. 배포 설정·인증서·암호·토큰은 저장소 밖에 둔다.

## 라이선스

[MIT](LICENSE). 서드파티 의존성은 각자의 라이선스를 따른다.
