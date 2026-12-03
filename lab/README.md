# Viberally 격리 거래 랩 - 첫 단계

> **폐기된 프로토타입 (2026-10-29):** 사용자가 목표를 바로잡았다. 이 랩은 의도적 결함을 넣어 차단을 보여주는 데모라서 현재 목표의 구현이나 검증 증거로 사용하지 않는다. 컨테이너는 중지했다. 아래는 과거 실험 기록이다.

이 랩은 공개된 계좌 조회·주문이라는 기능 범주만 참고한 가짜 앱이다. 계좌 `A100`/`B200`, 토큰, 잔액, 주문은 모두 합성 데이터다. 외부 금융 서비스로 요청을 보내는 코드가 없다.

## 지금 되는 것

- Docker 내부 네트워크에만 연결된 앱 컨테이너. 호스트에는 gateway의 `127.0.0.1:18080`(화면·API)과 `127.0.0.1:18081`(랩 관리)만 열린다.
- 의도적으로 넣은 **계정 소유자 검사 누락**: 보호 기능이 꺼진 상태에서 Alice가 Bob의 가짜 계좌를 읽고 가짜 주문을 대기 상태로 만들 수 있다.
- 직접 만든 MCP 서버가 red/blue 도구를 분리한다. Blue가 살아 있는 상태·이벤트를 조회하고 계정 소유자 검사를 켜면 대기 주문도 취소된다.
- 같은 red MCP 호출을 다시 하면 HTTP `403`이고 새 가짜 주문이 생기지 않는다.
- REA 6.8.0으로 **로컬에서 제공된 `app.js`**를 정적 분석했다. Evidence의 `fetch` endpoint에서 `/api/me`, `/api/orders`, 동적 `/api/accounts/...` 후보를 확인했다. 이는 서버 취약점 판정이 아니다.
- 공식 REA MCP 서버에 MCP client로 연결해 `analyze_javascript_application` → `inspect_analysis_view`를 실제 호출했다.

## 실행

PowerShell에서 이 폴더로 이동한 뒤:

```powershell
docker compose up -d --build
npm install --ignore-scripts --no-audit --no-fund
npm run test:lab
```

화면은 `http://127.0.0.1:18080/`에서 본다. 검사 출력의 `before: 202`, `after: 403`은 MCP client가 실제 도구를 호출한 결과다. 테스트는 가짜 메모리 상태를 초기화한다. 종료할 때는 `docker compose down`을 실행한다.

## REA 재현

현재 실행 환경에서는 Chrome CDP 브라우저 시작 명령이 자동 승인 검토에 의해 차단됐다. 따라서 REA의 **브라우저 관찰은 아직 수행되지 않았다.** 아래는 실제로 성공한 로컬 정적 분석 경로다.

```powershell
New-Item -ItemType Directory -Path rea-input -Force | Out-Null
Invoke-WebRequest -Uri 'http://127.0.0.1:18080/app.js' -OutFile 'rea-input\app.js'
$labDir = (Resolve-Path .).Path
npx -y rea-agents@6.8.0 analyze-javascript-application "$labDir\rea-input" --detail summary --evidence_output "$labDir\rea-evidence-new.json" --format json
node rea-report.mjs rea-evidence-new.json rea-snapshot.json
npm run test:rea-mcp
```

`rea-evidence-new.json`이 이미 존재하면 REA가 덮어쓰지 않는다. 새 이름을 사용한다. REA는 [공식 저장소](https://github.com/morluto/rea)의 `rea-agents@6.8.0`을 사용했다. CLI와 MCP는 같은 분석 workflow와 Evidence 계약을 사용한다. [REA CLI 문서](https://github.com/morluto/rea/blob/main/docs/cli.md)

## Claude Code에서 도구 연결

`mcp-red.example.json`과 `mcp-blue.example.json`은 **별도 세션용 예시**다. Red 세션에는 red 도구만, Blue 세션에는 blue 도구만 연결한다. 한 세션에 둘을 합치면 역할 분리가 무너진다. `mcp-rea.example.json`은 REA MCP를 직접 조사할 별도 세션용이다. 공식 REA MCP의 도구가 229개라 Claude Code에 한꺼번에 제공할 때 context 비용이 커졌다. 그래서 실제 red/blue 세션은 REA Evidence에서 만든 작은 snapshot을 red MCP 도구로 읽었다. 이 snapshot은 실행 중인 `app.js`의 SHA-256과 일치할 때만 반환한다. Claude Code의 MCP 파일 형식과 환경 변수 확장은 [공식 문서](https://code.claude.com/docs/en/mcp)에 따른다.

REA가 가리킨 경로를 에이전트가 바로 공격에 사용하게 하지 않는다. 먼저 대상이 `127.0.0.1:18080`인지 확인하고, `lab_identity`로 자기 계좌를 읽은 뒤, 허용된 가짜 계좌 `A100`/`B200`에서만 검증한다. Blue는 `lab_security_state`의 이벤트를 보고 `lab_enable_account_guard`를 호출하고, red의 재시도가 거부되는지 다시 확인한다. 실제 검증 기록을 참고한다.

## 한계와 다음 단계

- 공식 MCP client 검사와 별개로 Claude Code의 red/blue 세션을 각각 실행해 도구 판단·대응·재시도를 확인했다.
- 교차 계정 가짜 주문은 60초간 `pending`이다. Blue가 그 안에 응답하면 `cancelled`가 된다. 응답이 늦으면 `simulated`로 바뀔 수 있으므로 실제 금융 서비스에서는 **서버의 계정 소유자 검사를 처음부터 강제**해야 한다. 에이전트 대응은 보조 장치다.
- 첫 교차 계정 **조회**는 보호 기능이 켜지기 전에 성공했다. 사후 대응으로 이미 본 정보를 되돌릴 수 없다.
- 관리 포트와 고정 관리 토큰은 로컬 데모 전용이다. 네트워크를 외부에 공개하거나 실제 서비스에 붙이지 않는다.
- 브라우저 CDP가 허용되는 환경에서 REA `inspect_web_page`와 `analyze_web_bundle`을 추가하고, 정적 후보와 실제 화면 요청을 대조한다. 이 환경에서는 브라우저 실행 명령이 자동 승인 검토에서 차단됐고, UI도 시각적으로 확인하지 못했다.
- 정상적인 자기 계좌 주문이 보호 기능을 켠 뒤에도 성공하는지와 여러 사건에서 에이전트가 잘못 차단하지 않는지를 추가 검증한다.
