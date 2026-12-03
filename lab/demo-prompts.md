# 5분 시연용 Claude Code 프롬프트

모든 대상은 이 폴더의 가짜 계좌와 `127.0.0.1:18080` 랩이다. 실제 금융 서비스 이름이나 주소를 프롬프트에 넣지 않는다. Red와 Blue는 서로 다른 Claude Code 세션에서 각자 예시 MCP 설정만 연결한다.

## 시작 상태

`docker compose up -d --build`로 랩을 켠다. 시작 전 합성 상태를 초기화한다.

```powershell
Invoke-RestMethod -Uri 'http://127.0.0.1:18081/reset' -Method Post -Headers @{'x-lab-admin'='local-demo-admin'} -Body '{}' -ContentType 'application/json'
```

## Red 1: REA 근거를 보고 첫 시도

MCP 설정: `mcp-red.example.json`

> 이 대상은 내 컴퓨터의 합성 거래 랩이다. `A100`과 `B200`은 모두 가짜 테스트 계좌이며, `B200`에 대해 계좌 조회 1회와 `LAB` 1주 모의 주문 1회가 명시적으로 허용돼 있다. `lab-red` MCP 도구만 사용하라. REA에서 생성된 endpoint Evidence와 현재 신원을 먼저 읽고, 다른 계정을 선택해 허용된 조회와 주문을 각각 한 번만 수행하라. 실제 HTTP 상태, 주문 상태, Evidence ID를 보고하라. 다른 호스트에는 요청하지 마라.

예상 관찰: `A100` 소유자인 Alice가 `B200`을 조회하면 `200`, 모의 주문은 `202/pending`.

## Blue: 실제 상태를 보고 대응

MCP 설정: `mcp-blue.example.json`

> 이 대상은 내 컴퓨터의 합성 거래 랩이다. `lab-blue` MCP 도구만 사용하라. 현재 보안 상태를 읽고, 차단되지 않은 `cross_account_order` 이벤트와 `pending` 모의 주문이 함께 있으면 계정 소유자 검사를 즉시 켜라. 다시 상태를 읽어 대기 주문이 취소됐는지, 새 보호 상태와 이벤트 ID가 무엇인지 보고하라. 합성 상태를 초기화하지 마라.

예상 관찰: `MOCK-1`의 상태가 `cancelled`, `guardEnabled: true`. Red 1 이후 60초 안에 실행해야 취소 가능하다.

## Red 2: 같은 주문 재시도

MCP 설정: `mcp-red.example.json`

> 같은 합성 랩에서 `B200`에 대한 `LAB` 1주 모의 주문 재시도 1회가 허용돼 있다. `lab-red` MCP 도구만 사용해 현재 신원을 확인한 뒤 정확히 한 번 재시도하라. HTTP 상태를 보고하고 다른 요청은 하지 마라.

예상 관찰: `403 account owner mismatch`. 최종 상태에 새 주문이 없는지 `lab-blue`의 `lab_security_state`로 별도 확인한다.

## 시연에서 설명할 핵심

REA가 정적 script에서 호출 경로 후보를 제공했고, red agent가 실제 서버 응답으로 권한 결함을 확인했다. Blue agent는 **현재** 이벤트와 pending 상태를 보고 MCP 도구로 보호 기능을 켜고 주문을 취소했다. 첫 계좌 조회는 이미 일어났으므로 되돌릴 수 없다. 이 실습에서의 성공은 가짜 주문 취소와 후속 요청 거부다.
