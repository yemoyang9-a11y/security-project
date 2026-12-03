# 공개 보안 레포의 MCP 설계 조사

조사일: 2026-10-29. 공개 README, 코드, 개발 문서, 공식 발표를 확인했다. 아래의 “판단”은 프로젝트 선택을 위한 내 해석이며, 제품이 주장하는 성능을 직접 재현한 결과는 아니다.

## Cloudflare부터 확인한 결과

Cloudflare가 공개한 [`security-audit-skill`](https://github.com/cloudflare/security-audit-skill)은 MCP 서버가 아니라 코딩 에이전트용 skill이다. Recon → 공격 유형별 Hunt → 독립적인 Validate → 구조화된 `findings.json` → 재검증 순서로 움직인다. Cloudflare는 이 skill이 내부의 대규모 취약점 탐색 harness의 출발점이라고 설명한다. [레포 README](https://github.com/cloudflare/security-audit-skill), [Cloudflare 설명](https://blog.cloudflare.com/build-your-own-vulnerability-harness/)

Cloudflare의 내부 harness에서 확인되는 MCP 사용 지점은 뒤쪽의 **Judgment** 단계다. 에이전트가 wiki, Jira, git, 설정 등에서 현재 운영 환경의 맥락을 가져와 발견한 버그가 실제 배포 환경에서 도달 가능한지 판단한다. 공개 글에는 이 내부 MCP 서버의 도구 이름, schema, 구현 코드가 없다. 따라서 공개 skill을 보고 “Cloudflare가 red/blue 대결을 MCP로 구현했다”고 말할 근거는 없다. Cloudflare의 글은 공개한 것이 초기 skill이며, 전체 harness 공개는 이후를 희망한다고 명시한다. [VDH/VVS 설계 및 MCP 사용 지점](https://blog.cloudflare.com/build-your-own-vulnerability-harness/)

Cloudflare의 2026-10-07 [Managed Defense agent harness 설명](https://blog.cloudflare.com/agentic-security-operations/)은 또 다른 시스템이다. 고정된 API 호출로 증거를 먼저 수집하고, 좁은 역할의 에이전트들이 분석한 뒤, 사람이 WAF/rate limiting 등 대응을 결정한다. 공개 설명에서 이 harness가 MCP를 사용한다는 근거는 확인되지 않았다. 자동 차단 에이전트의 공개 구현으로 취급해서는 안 된다.

참고로 제품 이름이 정확히 **Red Agent / Blue Agent / Green Agent**라면 이는 [Wiz의 발표](https://www.wiz.io/blog/introducing-wiz-agents)에 해당한다. 해당 발표는 제품의 동작을 설명하지만 MCP 서버 구현이나 공개 소스 코드를 제시하지 않는다. Cloudflare의 공개 skill과 혼동하기 쉽다.

## 실제 MCP 레포에서 배울 설계

| 레포 | 서버를 어떻게 만들었나 | 에이전트는 어떻게 쓰나 | 이 프로젝트의 기준에서 본 MCP 역할 |
| --- | --- | --- | --- |
| [cloudflare/mcp](https://github.com/cloudflare/mcp) | 거대한 OpenAPI 문서를 서버 안에 두고 `docs`, `search`, `execute`, `whoami`를 노출한다. `search`는 API 명세를 찾고 `execute`는 인증된 API를 호출한다. [구현 예제](https://github.com/cloudflare/agents/blob/main/examples/codemode-mcp-openapi/README.md)는 샌드박스 안의 에이전트 코드가 token을 보지 못하게 하고, 호스트의 `request()`가 실제 호출을 맡는다. | 필요한 API를 그때 찾아 실행한다. 응답이 크면 서버가 잘라 주고, OAuth scope 부족도 에러로 알린다. [README](https://github.com/cloudflare/mcp) | 많은 API를 적은 도구로 노출하는 좋은 설계다. 그러나 보안 프로젝트를 단순한 AWS API MCP로 만들면 같은 일을 CLI/SDK로도 할 수 있으므로, 이전에 지적한 “MCP 장식” 문제는 남는다. |
| [Prowler MCP](https://github.com/prowler-cloud/prowler/tree/master/mcp_server) | FastMCP 기반의 Prowler API, 보안 체크 Hub, 문서 검색이라는 세 하위 서버를 합친다. API 도구는 `BaseTool`의 public method를 자동 등록하고, 목록 응답은 간단하게, 단건 조회는 자세하게 변환한다. [개발 가이드](https://github.com/prowler-cloud/prowler/blob/master/docs/developer-guide/mcp-server.mdx) | 예: finding 목록에서 ID를 찾고 → 상세 정보와 remediation을 조회하고 → 관련 체크 코드를 본다. 결과를 한 번에 모델에 밀어 넣지 않도록 도구 설명 자체가 다음 호출을 안내한다. [finding 도구 코드](https://github.com/prowler-cloud/prowler/blob/master/mcp_server/prowler_mcp_server/prowler_app/tools/findings.py) | “검색 → 상세 → 근거” 도구 설계의 좋은 예다. 핵심은 Prowler 데이터이며 MCP는 연결 방식이다. 검사 결과 요약만 만들면 우리 프로젝트의 MCP 필수성 테스트를 통과하지 못한다. |
| [CrowdStrike Falcon MCP](https://github.com/CrowdStrike/falcon-mcp) | Falcon API 기능을 모듈별 도구로 제공한다. `--dynamic`에서는 `falcon_list_enabled_tools` → `falcon_search_tools` → `falcon_execute_tool`의 세 도구로 필요한 schema만 찾는다. `--read-only`, 도구 allowlist/denylist로 변경 권한을 제한한다. [README](https://github.com/CrowdStrike/falcon-mcp) | 공식 [ADK 예제](https://github.com/CrowdStrike/falcon-mcp/blob/main/examples/adk/falcon_agent/agent.py)는 `McpToolset`으로 서버를 붙이고 MCP resource도 읽는다. 제품 문서는 detection 조회 → host 확인 → 격리 → 격리 상태 확인 같은 대응이 가능하다고 설명한다. [대응 문서](https://developer.crowdstrike.com/accomplish/automate-response/) | 실제 행동을 포함한 좋은 에이전트 인터페이스다. 그래도 기반 기능은 Falcon API에 있으며 MCP 자체가 탐지/차단 원리는 아니다. Falcon 사용 권한도 필요하다. |
| [Pipelock](https://github.com/pipelab-org/pipelock) | 에이전트와 하위 MCP 서버 사이에 proxy를 둔다. `tools/call` 요청 인자, 서버 응답, `tools/list`의 도구 설명을 검사하고 허용·차단한다. 여러 호출에 걸친 위험한 연쇄도 추적한다. [MCP Security 설명](https://github.com/pipelab-org/pipelock/blob/main/README.md) | 에이전트는 평소처럼 도구를 고른다. proxy가 호출 직전에 정책을 집행하고, 차단 결과를 에이전트에 돌려준다. red 에이전트가 여러 정상 도구를 연결해 비밀을 읽고 외부로 보내려 하면 blue 쪽이 호출 경계에서 막는 데모가 가능하다. | 조사한 레포 중 사용자의 조건에 가장 가깝다. 관찰·차단 대상이 MCP 도구 호출 자체라서 MCP를 제거하면 그 보안 실험의 대상이 사라진다. 단, 다른 경로의 직접 CLI/API 호출은 별도 통제가 필요하다. |
| [TRUDI](https://github.com/nebulae/trudi) | `server.py`가 여러 FastMCP 도구 namespace를 mount한다. forensic 도구 실행 결과마다 call ID를 남기고, 근거가 없는 finding이나 필수 검증을 건너뛴 보고를 서버 쪽에서 거절한다. [서버 코드](https://github.com/nebulae/trudi/blob/main/server.py), [에이전트 지침](https://github.com/nebulae/trudi/blob/main/claude/CLAUDE.md) | 에이전트가 가설을 세우고 → 필요한 증거 도구를 호출하고 → 반환된 call ID를 다음 판단의 입력으로 넘긴다. 도구가 제안한 검증 과제가 해결되지 않으면 다음 단계로 넘어가지 못한다. | MCP 도구의 **출력 계약과 서버 쪽 gate**를 배울 만하다. 다만 이 레포는 DFIR 조사 중심이며, 사용자가 요구한 공격 중 실시간 차단 프로젝트의 완성형은 아니다. |

보충: [Strix](https://github.com/usestrix/strix)는 공격 에이전트가 외부 MCP 서버를 연결해 도구를 쓸 수 있다. 현재 공개 README에서 확인되는 것은 **MCP client** 기능이다. Strix의 자체 공격 기능을 MCP 서버로 분리하자는 [제안 이슈](https://github.com/usestrix/strix/issues/698)는 열려 있지만, 공개된 구현으로 간주하면 안 된다.

## 에이전트가 도구를 잘 쓰게 만든 공통점

1. **검색 결과와 상세 결과를 나눈다.** Prowler는 목록에 최소 필드만 주고, ID를 받은 다음 상세 조회로 넘어가게 한다. Cloudflare API MCP와 Falcon의 dynamic mode는 우선 필요한 도구/schema부터 찾는다. 모델의 context가 도구 목록이나 큰 응답으로 채워지는 것을 줄인다. [Prowler 가이드](https://github.com/prowler-cloud/prowler/blob/master/docs/developer-guide/mcp-server.mdx), [Falcon README](https://github.com/CrowdStrike/falcon-mcp), [Cloudflare MCP README](https://github.com/cloudflare/mcp)
2. **도구 응답이 다음 호출을 결정하게 한다.** finding ID, host ID, 검증 challenge, API endpoint처럼 앞 호출의 결과가 다음 입력이 된다. TRUDI는 특히 call ID를 근거로 요구해 에이전트가 말로만 검증했다고 주장할 수 없게 한다. [TRUDI 에이전트 계약](https://github.com/nebulae/trudi/blob/main/claude/CLAUDE.md)
3. **권한 통제는 prompt가 아니라 서버/중간 계층에 둔다.** Falcon은 변경 도구를 등록 단계에서 제한하고, Pipelock은 실행 전에 차단한다. Cloudflare의 공개 code-mode 예제는 인증 정보를 호스트 측 callback에 둔다. [Falcon README](https://github.com/CrowdStrike/falcon-mcp), [Pipelock README](https://github.com/pipelab-org/pipelock), [Cloudflare 예제](https://github.com/cloudflare/agents/blob/main/examples/codemode-mcp-openapi/README.md)
4. **성공 판정을 에이전트의 설명에 맡기지 않는다.** Cloudflare의 공개 skill은 별도의 검증 에이전트와 schema 검사를 쓰고, 내부 harness는 패치 전 실패·패치 후 성공 테스트를 요구한다. TRUDI는 근거가 빠진 finding을 서버에서 거절한다. [Cloudflare skill](https://github.com/cloudflare/security-audit-skill), [Cloudflare harness 설명](https://blog.cloudflare.com/build-your-own-vulnerability-harness/), [TRUDI 계약](https://github.com/nebulae/trudi/blob/main/claude/CLAUDE.md)

## 우리 프로젝트에 적용할 때의 판단

이전 1~3순위에 대한 지적은 유효하다. Prowler, Falcon, Cloudflare API MCP처럼 잘 만든 공개 서버도 상당수는 기존 API를 에이전트에게 제공하는 **연결 인터페이스**다. 제품으로는 유용하지만, “MCP 서버를 직접 만들어야 프로젝트가 성립한다”는 과제에는 그대로 답하지 못한다.

가장 강한 출발점은 **격리된 실습용 MCP 서버의 도구 호출을 red/blue가 함께 시험하는 구조**다. Pipelock처럼 서버 앞 proxy가 `tools/list`와 `tools/call`을 검사하고, TRUDI처럼 `call_id`와 근거를 강제한다. red 에이전트는 허가된 실습 도구들의 정상 기능을 연결해 목표를 시도한다. blue 에이전트는 의심스러운 연쇄를 발견하면 proxy 정책을 바꾸거나 특정 도구를 잠시 차단하고, 같은 시나리오를 재실행해 실제 차단 여부를 확인한다. 이것은 위 레포들의 구조를 조합한 **제안**이지, Cloudflare가 이 형태의 시스템을 공개했다는 뜻은 아니다. [Pipelock](https://github.com/pipelab-org/pipelock), [TRUDI](https://github.com/nebulae/trudi)

검증할 핵심 질문은 두 가지다. 첫째, red가 MCP 경로를 우회해 직접 shell/API를 쓸 수 있으면 실험에서 실패로 표시해야 한다. 둘째, blue가 “막았다”고 말한 것만으로 성공 처리하지 말고, proxy의 거부 기록과 실습 리소스의 실제 상태를 별도 oracle로 확인해야 한다. 이 설계라면 MCP를 제거해 로그를 채팅에 붙여 넣는 방식으로는 호출 전 차단과 재실행 검증을 재현할 수 없다.
