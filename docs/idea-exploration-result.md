# 보안 프로젝트 아이디어 탐색 결과

> 탐색일: 2026-10-29 / 메타프롬프트: [idea-exploration-metaprompt.md](./idea-exploration-metaprompt.md)
>
> **전제:** 이 프로젝트는 본인 소유 계정과 의도적으로 취약하게 만든 공개 실습 환경(CloudGoat, flaws.cloud 등)에서만 돌리는 교육·방어 목적 프로젝트다. 공격 기법은 운영 가능한 단계별 절차로 쓰지 않고, 이미 공개된 공격 시뮬레이션 도구(Stratus Red Team 등)가 랩에서 재현해 주는 기법을 에이전트가 어떻게 조합하고 그걸 어떻게 탐지·방어하는가라는 설계 수준으로만 다룬다. 실제 무기화 코드는 만들지 않는다.

## 1. 사전 조사 결과

### 이미 존재하는 보안 MCP 서버 (차별화 기준)

- **Prowler MCP (공식):** 멀티 클라우드 보안 설정 점검(CSPM) 도구 Prowler가 2025년 공식 MCP 서버를 출시. "스캐너 결과를 AI가 조회·요약"하는 방향은 이미 공식 제품이 점령 → 이쪽은 차별화 어려움. (https://docs.prowler.com/getting-started/products/prowler-mcp , https://pypi.org/project/prowler-mcp/)
- **AWS Labs Security Agent MCP (Apache-2.0):** 코드 보안 스캔·live 앱 점검. 역시 "점검" 성격. (https://awslabs.github.io/mcp/servers/security-agent-mcp-server)
- **groovyBugify/aws-security-mcp (MIT):** AI가 AWS 보안 서비스와 상호작용하는 범용 서버. 공격 도구 아님. (https://mcpservers.org/servers/groovyBugify/aws-security-mcp)
- **jaikumar3/aws-pentest-mcp:** AWS 펜테스트를 직접 다루는 드문 예. enumeration·scanning·분석 모듈 소개. 라이선스 불명확 → repo 직접 확인 필요. (https://lobehub.com/ko/mcp/jaikumar3-aws-pentest-mcp)

**결론:** "설정 점검을 AI로 조회"는 레드오션. 빈 자리는 **공격과 방어를 하나의 랩 안에서 맞붙이고, 에이전트가 그 경로를 스스로 엮는** 쪽. 본인 흥미 지점("조각이 경로로 이어지는 순간")과 겹친다.

### 쓸 수 있는 오픈소스 도구 상태

- **CloudGoat (Rhino Security Labs):** 일부러 취약하게 만든 AWS 환경을 Terraform으로 띄움. 공격 실습 "표적지"로 최적. 라이선스는 집계 사이트마다 BSD-3/MIT로 엇갈림 → repo LICENSE 직접 확인. 2026 초까지 활동 흔적. (https://github.com/RhinoSecurityLabs/cloudgoat)
- **Stratus Red Team (Datadog):** 클라우드 공격을 **랩에서 재현(emulation)**. MITRE ATT&CK 전술별 AWS 기법 카탈로그 + 각 기법 "detonate" 명령. live 계정 전제 → 본인 통제 환경에서만. **이 프로젝트의 핵심 부품.** 공격 코드를 직접 짜지 않고 검증된 도구를 MCP로 감싸면 안전·재현성 동시 확보. (https://securitylabs.datadoghq.com/articles/cyber-attack-simulation-with-stratus-red-team/ , https://opensource.datadoghq.com/projects/stratus-red-team/)
- **Pacu (Rhino):** AWS 공격 프레임워크. BSD-3-Clause, 2026-03 활동 흔적. 모듈형이라 MCP로 감싸기 좋으나 실제 공격 모듈 → 범위를 랩으로 엄격 제한. (https://www.wiz.io/academy/pacu-overview)
- **Prowler / ScoutSuite:** 방어쪽(설정 점검) 부품. 공격 결과가 "왜 가능했는지" 설명에 사용.

### 최근 실제 클라우드 공격 사례 (정상 기능 악용형)

- **Codefinger (2025-01):** 본인이 본 S3 협박 사례. 버그가 아니라 AWS 정상 기능(SSE-C 암호화 + 라이프사이클 규칙) 악용. (https://rewind.com/blog/codefinger-how-an-emerging-ransomware-threat-exploited-an-aws-s3-encryption-feature-to-hold-data-hostage/ , https://www.bleepingcomputer.com/news/security/ransomware-abuses-amazon-aws-feature-to-encrypt-s3-buckets/)
- **LLMjacking:** 탈취 자격증명으로 피해자 Bedrock을 켜서 LLM을 돌리고 요금을 떠넘김. 로깅을 끄거나 CloudTrail에 안 남는 API를 골라 탐지 회피. "내 계정으로 공격자가 Claude를 돌린다" = 시연 충격 큼. (https://www.sysdig.com/blog/growing-dangers-of-llmjacking , https://www.csoonline.com/article/3535433/llmjacking-how-attackers-use-stolen-aws-credentials-to-enable-llms-and-rack-up-costs-for-victims.html)

두 사례의 공통점(정상 기능 악용 + 탐지 회피 + CloudTrail이라는 단서)이 아이디어 전체를 관통.

## 2. 발산 — 아이디어 16개

형식: 한 줄 설명 + MCP 필수성 테스트(T1 분기 / T2 연결 / T3 제거). 공격 기법은 전부 공개 도구가 랩에서 재현하는 범위로 한정.

**클라우드 (공격/레드)**

1. **IAM 권한상승 경로탐색 에이전트** — 랩 계정 IAM 정책을 열거하고 "이 권한으로 뭘 더 할 수 있나" 판단해 상승 경로를 한 단계씩. `T1 O / T2 O / T3 O`
2. **공격 그래프 내레이터** — Stratus로 기법 재현 후 CloudTrail 로그를 읽어 "공격자가 뭘 했는지" 그래프로 재구성. `T1 O / T2 O / T3 O`
3. **S3 데이터 인질극 재현 랩(안전판 포함)** — Codefinger류를 랩 버킷에서만, 실제 삭제 없이 시뮬레이션 모드로 재현하고 복구 가능성 제시. `T1 △ / T2 O / T3 O`
4. **LLMjacking 탐지·시연 랩** — 랩 계정에서 Bedrock 오남용 재현, 에이전트가 CloudTrail/비용 신호로 탐지. `T1 O / T2 O / T3 O`
5. **노출 자격증명 → 영향범위 자동 평가** — "이 키가 유출됐다면 뭘 할 수 있나"를 랩에서 읽기 위주로 탐색해 blast radius 산출. `T1 O / T2 O / T3 O`

**클라우드 (방어/블루)**

6. **CloudTrail 침해 분석 에이전트** — 로그를 읽고 "정상 기능 악용" 시그널(라이프사이클 변경, 로깅 중단 등)을 쫓아 사건 서술. `T1 O / T2 O / T3 O`
7. **오탐 선별 트리아지 에이전트** — GuardDuty 경보를 받아 주변 로그를 스스로 더 끌어와 진짜/가짜 판정. `T1 O / T2 O / T3 O`
8. **자동 봉쇄 에이전트** — 탐지 후 "이 키를 비활성화할까?"를 사람에게 묻고 승인 시 격리(랩 한정). `T1 O / T2 O / T3 O`
9. **설정 드리프트 공격가능성 해설기** — Prowler 점검 결과를 받아 "이 설정이 어떤 공격으로 이어지나" 연결 설명. `T1 △ / T2 O / T3 △`

**클라우드 (공격 vs 방어 맞대결 — 퍼플)**

10. **퍼플팀 대결 아레나** ⭐ — 레드 에이전트가 랩에서 공격을 재현, 동시에 블루 에이전트가 CloudTrail만 보고 추격·탐지. 두 로그를 나란히. `T1 O / T2 O / T3 O`
11. **탐지 규칙 자동 검증** — 공격 재현 → 내 탐지 규칙이 잡나 확인 → 못 잡으면 규칙 보강 제안. `T1 O / T2 O / T3 O`
12. **MTTD 측정기** — 공격 재현 시각과 탐지 시각 차(평균 탐지 시간)를 자동 측정. `T1 △ / T2 O / T3 O`

**웹/기타 (비교용)**

13. **PHP2Shell류 랩 패치 검증 에이전트** — 취약 버전 컨테이너에서 패치 전후 동작 차이 확인. `T1 △ / T2 O / T3 △`
14. **의존성 취약점 연결 분석** — SBOM을 읽어 "이 취약점이 실제 코드 경로로 닿나" 추적. `T1 O / T2 O / T3 O`
15. **컨테이너 탈출 랩 해설기** — 취약 설정 컨테이너에서 경계 넘는 과정을 랩 한정 서술. `T1 △ / T2 O / T3 O`
16. **프롬프트 인젝션 샌드박스** — MCP 도구 결과에 악성 지시를 심어 두고 에이전트가 안 넘어가는지 검증. `T1 O / T2 O / T3 O`

**탈락(T1~T3 중 실패):** 9번(T3 애매 — Prowler MCP 기존재), 13번(T1 실패 — 경로 사실상 고정). 3번은 통과시키되 T1 약해 감점.

## 3. 수렴 — 통과 아이디어 채점

가중치: 아하×2, 시연×2, 클라우드, 실용, 검증. 만점 35점.

| # | 아이디어 | 아하×2 | 시연×2 | 클라우드 | 실용 | 검증 | 합계 |
|---|---|---|---|---|---|---|---|
| 10 | 퍼플팀 대결 아레나 | 10 | 10 | 5 | 4 | 5 | **34** |
| 2 | 공격 그래프 내레이터 | 10 | 8 | 5 | 4 | 4 | **31** |
| 4 | LLMjacking 탐지·시연 랩 | 8 | 10 | 5 | 4 | 4 | **31** |
| 1 | IAM 권한상승 경로탐색 | 10 | 8 | 5 | 3 | 4 | 30 |
| 6 | CloudTrail 침해 분석 | 8 | 6 | 5 | 5 | 4 | 28 |
| 11 | 탐지 규칙 자동 검증 | 6 | 6 | 5 | 5 | 5 | 27 |
| 5 | 노출 자격증명 영향범위 | 8 | 6 | 5 | 5 | 3 | 27 |
| 16 | 프롬프트 인젝션 샌드박스 | 8 | 6 | 2 | 3 | 5 | 24 |
| 7 | 오탐 트리아지 | 6 | 4 | 5 | 4 | 3 | 22 |

**상위 3개: 10번(퍼플팀 대결 아레나), 2번(공격 그래프 내레이터), 4번(LLMjacking 탐지 랩).**

## 4. 심화 — 상위 3개

### 1위. 퍼플팀 대결 아레나 (CloudTrail Showdown)

**한 줄 피치:** 본인 통제 랩 계정에서 "레드 에이전트"가 공개 도구(Stratus Red Team)로 공격을 재현하는 동안, "블루 에이전트"는 CloudTrail 로그만 보고 그 공격을 실시간 추격·식별. MCP 서버가 두 에이전트에게 각각 공격·탐지 도구를 쥐여 준다.

**친구 시연 시나리오(5분):** 화면을 좌우로 나눔. 왼쪽 레드, 오른쪽 블루. 레드가 랩에서 기법 하나를 재현하면 몇 초 뒤 오른쪽 블루가 "방금 비정상 행위 감지, 어떤 전술로 보임, 관련 로그는 이것"이라고 스스로 끌어와 말함. 마지막에 블루가 사건 타임라인을 한 장으로 재구성. **"와" 지점:** 두 AI가 같은 로그를 두고 쫓고 쫓기는 장면, "정상 기능을 썼을 뿐인데 공격 흔적으로 드러나는" 순간.

**아하 순간:** "라이프사이클 규칙", "SSE-C", "로깅 설정" 같은 **알던 정상 기능**이 블루 에이전트 눈에는 **공격 시그널**로 이어진다. Codefinger에서 느낀 그 감각을 양쪽에서 보여줌.

**MCP 서버 설계 (도구 목록):**
- `list_attack_techniques` — 입력: 없음 / 출력: 랩 재현 가능 기법 카탈로그 / 감쌈: Stratus catalog
- `detonate_technique` — 입력: 기법 ID, 랩 환경 ID / 출력: 재현 결과 / 감쌈: Stratus Red Team (랩 한정, dry-run 기본)
- `query_cloudtrail` — 입력: 시간창·필터 / 출력: 이벤트 목록 / 감쌈: CloudTrail API (읽기 전용)
- `get_resource_state` — 입력: 리소스 ARN / 출력: 현재 설정 / 감쌈: AWS describe API (읽기 전용)
- `correlate_events` — 입력: 이벤트 집합 / 출력: ATT&CK 전술 매핑 / 감쌈: 자체 룰 + LLM 판단
- `build_timeline` — 입력: 상관분석 결과 / 출력: 사건 타임라인

**에이전트 루프:** 블루는 `query_cloudtrail`로 최근 이벤트 확인 → 수상하면 `get_resource_state`로 실제 변경 확인 → `correlate_events`로 전술 추정 → 더 봐야 하면 다시 `query_cloudtrail`로 범위 축소. **이 "결과 보고 다음 쿼리를 스스로 고르는" 부분이 T1이고 스크립트로 대체 불가.**

**왜 MCP가 핵심인가:** T1 — 블루의 다음 조회는 직전 결과에 달려 고정 스크립트 불가. T2 — detonate→cloudtrail→resource_state→correlate→timeline 5개 도구가 결과를 물고 이어짐. T3 — 두 에이전트에게 도구를 주는 MCP 층을 빼면 "대결"이 성립 안 함.

**실습 환경과 안전장치:** CloudGoat로 띄운 전용 랩 계정에서만. `detonate_technique` 기본 dry-run, 실제 실행은 환경 ID가 랩 화이트리스트에 있을 때만. 블루 도구는 전부 읽기 전용. 비용 알람·하루 상한. 파괴적 동작은 전부 시뮬레이션 또는 사람 승인.

**단계별 마일스톤:**
1. 블루 단독 MVP — `query_cloudtrail`+`correlate`+`timeline`만. 내가 콘솔에서 뭔가 하면 에이전트가 설명. (이것만으로 친구 시연 가능)
2. 레드 붙이기 — Stratus 한 기법을 MCP로 감싸 자동 재현.
3. 좌우 대결 UI — 둘을 나란히.
4. 점수화 — 탐지 성공률·탐지 시간(MTTD) 표시.

**검증 방법:** Stratus는 "내가 뭘 공격했는지"를 정답으로 앎 → 블루 판정을 그 정답과 대조하면 혼자 명확히 확인(혼자 검증 가능성 5점 근거).

**예상 난관·차별점:** 난관은 CloudTrail 로그 지연(몇 분)이라 "실시간"이 아닌 "준실시간" → 시연 시 대기 구간 편집 또는 짧은 지연 감수. 차별점은 기존 보안 MCP가 전부 "점검/조회"인데 이건 "공격·방어를 한 랩에서 에이전트끼리 맞붙이고 판정을 자동 채점".

### 2위. 공격 그래프 내레이터

**한 줄 피치:** 랩에서 공격 재현 후, 에이전트가 CloudTrail 로그만으로 "공격자가 밟은 경로"를 그래프로 복원해 이야기로 전달.

**아하 순간:** 흩어진 로그 수백 줄이 "키 탈취 → 권한 열거 → 라이프사이클 변경 → 데이터 위협"이라는 하나의 선으로 이어지는 순간. "흐름 재구성"에 가장 가까움.

**MCP 설계:** `query_cloudtrail`, `get_resource_state`, `resolve_identity`(어떤 키·역할이 한 주체인지), `link_events`(인과 연결), `render_graph`. **에이전트 루프:** 의심 이벤트에서 시작해 "이 행동이 가능하려면 그 전에 무엇이 있었어야 하나"를 거꾸로 질의하며 그래프 확장 — 이 역추적이 T1.

**마일스톤:** ① 단일 사건 타임라인 → ② 여러 주체·세션 묶기 → ③ 그래프 시각화 → ④ "이 지점을 막았다면" 가정 분석. **검증:** 재현 공격의 실제 순서가 정답이므로 복원 그래프와 대조. **차별점:** 상용 도구는 규칙 기반 상관분석, 여기선 에이전트가 "다음에 뭘 끌어올지" 판단.

### 3위. LLMjacking 탐지·시연 랩

**한 줄 피치:** "내 AWS 계정에서 공격자가 Bedrock으로 LLM을 돌려 요금을 떠넘긴다"는 실제 사례를 랩 계정에서 안전하게 재현하고, 에이전트가 비용·로그 신호로 탐지.

**아하 순간:** "Bedrock이라는 정상 서비스"가 "남의 지갑으로 도는 공격"이 되는 연결. 공격자가 CloudTrail에 안 남는 API를 골라 쓴다는 탐지 회피의 존재. 시연 충격도 최대.

**MCP 설계:** `simulate_bedrock_abuse`(랩 계정에서 소액·상한 내 실제 호출 또는 모의), `query_cloudtrail`, `get_cost_signal`(Cost Explorer/예산), `check_logging_status`(로깅 꺼졌는지), `correlate`. **루프:** 비용 급증 신호 → 어떤 주체가 유발했나 로그 질의 → 로깅 꺼져 있으면 다른 단서로 우회 → 판정. **검증:** 내가 재현한 호출량이 정답.

**안전장치(특히 중요):** Bedrock 실제 호출은 매우 낮은 요금 상한·모델 최소 호출로 묶고, 가능하면 "비용 신호"만 모의 주입해 실제 과금 없이 탐지 로직만 검증하는 모드를 기본으로. 전용 계정·예산 알람 필수.

## 5. 최종 추천

**1위 "퍼플팀 대결 아레나" 추천.**

본인 흥미 지점과 가장 정확히 맞음. 재밌어한 건 "공격자의 창의성을 구경"이면서 "알던 조각이 경로로 이어지는 순간"이었는데, 이 아이디어는 그 둘을 한 화면에 올림 — 레드가 경로를 만들고 블루가 되짚어 드러냄. 친구 시연성 최고(두 AI가 쫓고 쫓기는 장면은 설명 없이 "와"). "내 계정은 괜찮나"(2번 동기)에도 답함 — 블루 쪽을 본인 계정에 겨누면 탐지 도구가 됨.

MCP가 장식이 아니라 기둥인 것도 분명. 두 에이전트에게 도구를 쥐여 주고 각자 결과를 보며 다음 수를 고르게 하는 층 자체가 MCP 서버 → 빼면 성립 안 함.

**현실적 조언:** 처음부터 레드·블루 둘 다 만들지 말고 **마일스톤 1(블루 단독)**부터. "내가 콘솔에서 뭔가 하면 AI가 로그로 읽어 설명"만으로도 친구 시연 거리가 되고, 공격 파트 안전장치 고민을 뒤로 미룰 수 있어 시작이 가볍다.

## 다음 선택지

1. 1위 아이디어로 brainstorming을 이어 제대로 된 설계 문서 작성
2. 상위 3개 중 다른 것 선택
3. 특정 아이디어의 안전장치·기술 스택을 더 깊게
