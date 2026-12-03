# CloudTrail + LLM 보안 에이전트와 겹치는 오픈소스 에이전트·MCP 서버 현황 (2026-11-01 기준)

> 조사 범위: CloudTrail·클라우드 감사 로그를 LLM/에이전트로 분석하는 오픈소스, AWS Labs CloudTrail MCP, MITRE ATT&CK MCP, CVE/NVD MCP, Sigma·로컬 로그 질의 MCP, 그리고 이들이 하지 않는 것.
> 표기 규칙: "README 확인"은 저장소 원문을 직접 가져와 읽은 것, "검색 스니펫"은 검색 결과 요약만 본 것(원문 미확인)이다. 별 개수·버전은 조회 시점 값이라 변할 수 있다.

## Q1. CloudTrail(또는 클라우드 감사 로그)을 LLM·에이전트로 분석하는 오픈소스 프로젝트

### Takeaway
"AiSOC"는 Cyble CEO Beenu Arora의 `beenuar/AiSOC`(MIT, 2026-05-02 공개)이며, CloudTrail을 S3+SQS로 수집하고 LLM 에이전트로 조사하는 가장 큰 오픈소스 AI SOC다. 다만 공개한 수치는 탐지 정확도가 아닌 "자기 일관성" 지표다. Tracecat·CAI·Wazuh MCP·Elastic Attack Discovery는 CloudTrail 전용이 아니고, 탐지율·오탐률을 공개한 곳은 없다. CloudTrail 전용 LLM 도구는 개인 프로젝트 수준(TraceTrail 등)이고, 정량 평가는 학술 논문 1편(CMC 2026, 코드 비공개)이 가장 가깝다.

### Cited Findings

**AiSOC (정체 확인)**
- 원본 저장소는 `github.com/beenuar/AiSOC`, 소유자는 Beenu Arora(위협 인텔리전스 기업 Cyble의 CEO·공동창업자)이며 개발비는 Cyble이 댄다고 credits 파일에 적혀 있다. 공개일은 2026-05-02 — [pasqualepillitteri.it 기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- 같은 README 문구를 복사한 저장소가 다른 계정에 여럿 있다: `UncleNiu-QingqiuHu/AiSOC`, `WhaleChao/AiSOC`, `Toufiqtoufiqbo/AiSOC`, `VishalBhatSoori/aisoc`, `sec-js/AiSOC`, `rios0rios0/AiSOC`, `Inter-maker228/AiSOC`. 기사는 설치 스크립트를 돌리기 전에 소유자를 확인하라고 권한다 — [검색 결과: UncleNiu fork](https://github.com/UncleNiu-QingqiuHu/AiSOC), [Toufiqtoufiqbo fork](https://github.com/Toufiqtoufiqbo/AiSOC), [기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- 라이선스 MIT, 별 5.8k / 포크 603 / 커밋 1,781, 버전 배지 21.0.0(README 확인, 2026-11-01). Releases 섹션은 비어 있어 마지막 커밋 날짜는 페이지에서 확인되지 않았다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- 기사 기준(2026-10-31): 별 5,489, 포크 561, 기여자 19명, 최신 릴리스 v20.4.0. README 배지(21.0.0)와 다르며, 하루 사이에 버전이 올랐을 가능성이 있다. 기사는 9월 23일 내부 감사 시점 8.1.0에서 10월 31일 20.4.0으로 버전이 급등했다며 "높은 버전 번호가 성숙도를 뜻하지 않는다"고 지적한다 — [기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- CloudTrail 입력: "S3의 CloudTrail organisation trail을 SQS로 알림 받아" 관리 이벤트, 데이터 이벤트, VPC flow logs를 수집한다. 수집기마다 재개 가능한 커서와 폴링 예산이 있다. 그 밖에 GCP Pub/Sub, Azure Event Hubs, syslog/CEF, 87개 커넥터, REST 배치 수집을 지원한다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- 구조: 수집 시 정규화 → Kafka → 탐지 융합(디스크의 7,015개 규칙 중 실행 가능한 2,530개 + 슬라이딩 윈도 규칙 76개) → 인시던트 상관 → AI 에이전트가 조사해 "Investigation Ledger"(프롬프트, 툴 호출, 인용, 판정, 토큰 비용)에 기록한다. 저장소는 Postgres, ClickHouse, Neo4j를 쓴다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc), [기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- LLM: 기본 설치는 API 키 없이 Ollama로 `llama3.2:3b-instruct-q4_K_M`(~2GB)을 CPU에서 돌린다. 외부 공급자 연결은 가능하지만 README는 "No hosted provider has ever been exercised here"라고 명시한다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- ATT&CK: "MITRE ATT&CK investigation"을 내세우지만, 기법을 어떻게 매핑하고 커버리지를 어떻게 재는지는 README에 설명이 없다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- 규칙 형식: `docs/detections/sigma-compilation.md`가 있고 Sigma 규칙 1,362개를 "refused"로 집계한다. `packages/aisoc-migrate`는 Splunk SPL, Sentinel KQL, Elastic EQL을 변환하는데, 번들 Splunk 규칙 2,005개 중 1,734개가 변환되고 그중 1,711개는 부분 변환이다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- 공개 지표(탐지율·오탐률 아님): 알림 감소율 75.3%(legacy grouping), 33.3%(production key), 24.5%(detection-shaped cohort). 트리아지 신뢰성은 50개 알림 중 JSON 강제 전 44개, 강제 후 50개에서 쓸 만한 출력이 나왔다. README 스스로 이 수치를 "substrate self-consistency measures, not live agent accuracy"라고 밝힌다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc)
- 기사의 주의점: 수치는 프로젝트 자체 코드에서 나왔고 제3자 재현이 없다. "executable"은 규칙이 테스트 이벤트에서 발화한다는 뜻이지 실제 공격을 탐지한다는 뜻이 아니다. 외부 보안 감사 기록이 없다. 9/23 내부 감사에서 quick start가 가짜 인시던트 15개를 띄우고 UEBA가 아무도 공급하지 않는 Kafka 채널을 읽고 있었다는 사실이 드러났다(이후 수정했다고 자체 선언). 이슈 #220(2026-05-27)에서 분류 에이전트가 프롬프트 인젝션으로 알림을 자동 종료하는 문제가 보고됐고 다음 날 수정됐다. Cyble은 같은 플랫폼 기반의 비공개 상용 제품을 따로 판다 — [기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- MCP: Claude, Cursor, Continue용 MCP 서버를 함께 제공한다(툴 목록은 README 첫 화면에 없음) — [beenuar/AiSOC](https://github.com/beenuar/aisoc)

**Tracecat**
- `TracecatHQ/tracecat`: "Open-source security automation platform for teams and AI agents". AGPL-3.0이며, `packages/tracecat-ee`와 EE 기능 게이트 코드는 유료 Enterprise 라이선스다. 별 3.9k / 포크 440 / 커밋 6,196 — [TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat)
- 기능: Temporal 기반 결정적 워크플로, 프롬프트·툴·MCP·서브에이전트·스킬을 갖춘 커스텀 에이전트, 케이스 관리, 테이블, nsjail 샌드박스. MCP는 양방향이다(Tracecat MCP를 노출하고, 에이전트가 원격 HTTP/OAuth 또는 `npx`/`uvx` 로컬 MCP를 소비). 커넥터 100개 이상, 호스팅 MCP 서버 50개 이상 — [TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat)
- README에 CloudTrail/GuardDuty 통합, ATT&CK 매핑, 평가 지표가 없다. CloudTrail은 오래된 포크의 "roadmap" 목록에만 있었다(미확인) — [TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat), [koo-projects/tracecat(포크)](https://github.com/koo-projects/tracecat)
- Helm chart와 EKS 템플릿은 source-available PolyForm Shield라는 제3자 서술이 있다(원문 미확인) — [brightcoding 블로그](https://blog.brightcoding.dev/2026/09/10/tracecathqtracecat-open-source-security-automation-for-ai-agents-and-teams)

**CAI (Alias Robotics)**
- `aliasrobotics/cai`는 **아카이브(읽기 전용)** 상태다. 커밋 이력을 하나로 합쳤고, 이후 릴리스·버그 수정·보안 패치가 없다. 스스로 "unmaintained attack tooling"이라 부르며, 후속은 상용 제품 CSI(Cybersecurity Superintelligence)다 — [aliasrobotics/cai](https://github.com/aliasrobotics/cai)
- 라이선스는 혼합이다. `src/cai/agents` 등 openai-agents-python 파생 부분은 MIT, 나머지는 "proprietary additions licensed for research purposes only"다. GitHub 사이드바에는 MIT만 표시되므로 LICENSE 원문 확인이 필요하다 — [aliasrobotics/cai](https://github.com/aliasrobotics/cai)
- 공개판 PyPI `cai-framework` 0.5.10(2025-12)이 마지막이고, 유료판 v1.1.5는 공개 PyPI에 없다. 별 약 9.8k, 포크 1.5k — [aliasrobotics/cai](https://github.com/aliasrobotics/cai)
- 공격·방어 자동화 프레임워크이며 MCP를 지원한다(`docs/mcp.md`). CloudTrail/AWS 로그와 ATT&CK 언급은 없다. 벤치마크는 공격 쪽에 몰려 있다: CAIBench(arXiv:2510.24317), Neurogrid CTF 1위(41/45), Dragos OT CTF 2025 32/34, 프레임워크 논문(arXiv:2504.06017)의 "인간 펜테스터 대비 3,600배 빠르고 156배 저렴" 주장. 블루팀 탐지 품질 지표는 없다 — [aliasrobotics/cai](https://github.com/aliasrobotics/cai)

**Wazuh MCP 서버**
- `gensecaihq/Wazuh-MCP-Server`: MIT, 별 262 / 포크 68 / 커밋 385, 최신 태그 v5.0.0(날짜 미표시). Docker Compose, GHCR 멀티아치 이미지, `pip install -e`(Python ≥3.11)로 설치하며 PyPI 패키지는 언급이 없다 — [gensecaihq/Wazuh-MCP-Server](https://github.com/gensecaihq/Wazuh-MCP-Server)
- 살아 있는 Wazuh Manager API 계정이 필요하고, 알림·취약점·컴플라이언스 툴은 Wazuh Indexer도 필요하다(Wazuh 4.8.0–4.14.7). 툴 55개(8개 툴셋, 읽기 41 / 쓰기 14; active response 포함). ATT&CK 전용 툴과 CloudTrail 언급은 없다 — [gensecaihq/Wazuh-MCP-Server](https://github.com/gensecaihq/Wazuh-MCP-Server)
- `evals/tool_selection.py`가 SOC 시나리오 25개(프롬프트 인젝션 2개 포함)로 툴 선택을 평가하지만 결과 수치는 공개하지 않는다 — [gensecaihq/Wazuh-MCP-Server](https://github.com/gensecaihq/Wazuh-MCP-Server)
- v4.2.1 릴리스 노트는 툴 48개라고 적었다(버전에 따라 툴 수가 변함) — [v4.2.1 release](https://github.com/gensecaihq/Wazuh-MCP-Server/releases/tag/v4.2.1)
- `socfortress/wazuh-mcp-server`: `pip install git+https://github.com/socfortress/wazuh-mcp-server.git`, Wazuh URL·계정을 환경변수로 받는 Manager API 연동이다(검색 스니펫) — [socfortress release](https://github.com/socfortress/wazuh-mcp-server/releases/tag/latest)
- `luislopezsanchez` Wazuh MCP(Manager API + OpenSearch Indexer)는 LobeHub에서 "unvalidated" 상태다 — [LobeHub](https://lobehub.com/mcp/luislopezsanchez-wazuh-mcp-server)

**Elastic Attack Discovery**
- LLM으로 알림을 분석해 관련 알림을 "attack narrative"로 묶고, 관련 사용자·호스트·가능한 위협 행위자와 대응하는 ATT&CK 매트릭스 부분을 보여 준다. LLM 커넥터가 최소 1개 필요하며(구독·프로젝트에 따라 Elastic Managed LLM 제공), 수동·예약·워크플로·Agent Builder 대화로 실행한다. 문서에 CloudTrail 언급은 없다(입력은 Elastic Security 알림) — [Elastic docs: Attack Discovery](https://www.elastic.co/docs/solutions/security/ai/attack-discovery)
- 가용성 표기가 출처마다 다르다. 현행 문서는 Serverless와 Elastic Stack 모두 GA로 적었고, docs-v3 프리뷰 빌드는 "Elastic Stack: Preview in 9.4 / GA 9.5+"라고 적었다(페이지·하위 기능 차이일 수 있음) — [Elastic docs](https://www.elastic.co/docs/solutions/security/ai/attack-discovery); [docs-v3 preview](https://docs-v3-preview.elastic.dev/elastic/docs-builder/docs/3706/solutions/security/ai/attack-discovery.md)
- 2024년 출시 때는 "Enterprise license 고객에게 8.14에서 제공"이라고 발표했다. 8.16 문서는 technical preview로 표기했다 — [BusinessWire 2024-05-06](https://www.businesswire.com/news/home/20240506012000/en/Elastic-changes-the-SIEM-game-with-AI-driven-security-analytics); [Elastic 8.16 docs](https://www.elastic.co/guide/en/security/8.16/attack-discovery.html)
- 라이선스 맥락: Elastic은 2024-08-29에 Elasticsearch·Kibana 소스의 **무료 부분**에 AGPLv3 선택지를 SSPL 1.0·ELv2와 나란히 추가했다 — [IT Brief UK](https://itbrief.co.uk/story/elastic-adds-agpl-option-to-elasticsearch-kibana-licences); [BusinessWire 2024-08-29](https://www.businesswire.com/news/home/20240829537786/en/Elastic-Announces-Open-Source-License-for-Elasticsearch-and-Kibana-Source-Code)
- 구독 비교 페이지에 "Attack Discovery" 행은 있지만, 추출본에서는 등급별 체크 표시가 빠져 있어 현재 요구 등급을 확인하지 못했다 — [Elastic subscriptions](https://www.elastic.co/subscriptions)
- Elastic은 Azure 가이드에서 Mistral-Small-3.1-24B-Instruct를 "Good performance for attack discovery"로 평가했다. 문서는 자체 "LLM performance matrix"로 링크하지만 그 수치는 이번 조사에서 확인하지 않았다 — [Elastic blog](https://www.elastic.co/cn/blog/elastic-ai-security-integration-microsoft-azure-ai-foundry-model-catalog); [Elastic docs](https://www.elastic.co/docs/solutions/security/ai/attack-discovery)

**CloudTrail을 LLM에 넣는 GitHub 프로젝트·글**
- `Shanmukha-Y/tracetrail` (README 확인): 로컬 CloudTrail JSON(`Records` 배열, `local-logs/`)을 LangChain+LangGraph+Ollama로 조사한다. AWS에 연결하지 않는다. MIT, 별 0, 커밋 18, 스스로 "experimental portfolio project"라 부른다. 기본 모델은 `qwen3.8:27b-q4_K_M`, 비교군은 Gemma 4·mistral-small3.2:24b. 예산은 증거 질의 최대 3회·모델 호출 4회, 툴은 읽기 전용이다. ATT&CK 매핑은 없다. LangSmith 오프라인 평가는 **자체 합성 케이스**(v8 4건)로만 했다. Qwen adaptive는 정밀도 100%·재현율 81.25%, fixed 검색 대조군은 재현율 45.83%였다. 규칙 기반 비교는 없고, 저자는 "semantic accuracy나 hallucination 측정이 아니다"라고 밝힌다 — [Shanmukha-Y/tracetrail](https://github.com/Shanmukha-Y/tracetrail)
- `ravindraved/cloudtrail-analyzer`: S3에서 로그를 받아 DuckDB에 색인하고 로컬 대시보드를 띄운다. AI는 Bedrock, Anthropic, OpenAI, Ollama 중에서 고른다(검색 스니펫, MCP 여부 미확인) — [ravindraved/cloudtrail-analyzer](https://github.com/ravindraved/cloudtrail-analyzer)
- `playroom-security/SentinelAI`: "CloudTrail Log Auditor"가 LLM과 boto3로 의심 활동·권한 상승·비정상 API 호출을 찾고, Lambda→Bedrock Claude 흐름을 쓴다(검색 스니펫) — [SentinelAI](https://github.com/playroom-security/SentinelAI)
- `jlhirata88/cloud-log-analysis`: 기존 CloudTrail JSON/gz 파일을 오프라인으로 분석해 조사 보고서를 만드는 Python 도구다. API를 호출하지 않으며 JSON Lines는 미지원(스니펫, LLM 사용 여부 미확인) — [jlhirata88/cloud-log-analysis](https://github.com/jlhirata88/cloud-log-analysis)
- DZone 글(2025-08): Strands Agent가 CloudTrail을 질의하고 빈도 패턴을 분석한 뒤 Bedrock Claude가 보고서를 쓴다 — [DZone](https://dzone.com/articles/ai-powered-aws-cloudtrail-analysis-strands-agent-bedrock)
- AWS Builder Center 가이드는 CloudTrail 이벤트를 로컬 Ollama 모델에 파이프로 넘겨 무단 호출·비정상 IP를 묻는 예시를 보여 준다 — [AWS Builder Center](https://builder.aws.com/content/3Fa0cXorWxqtKkchBKKQQwy1b3G/run-ai-locally-for-aws-security-work-the-complete-ollama-guide)
- 규칙 기반(LLM 없음) CloudTrail→ATT&CK: `SanayKrishna/Mitre-Cloudtrail-Detection`(규칙 39개, 기법 20개, 전술 9개), `CasimirTerr/cloudtrail-threat-detector`(EventBridge→Lambda→SNS, 알림마다 ATT&CK 태그), `NosferatuUnitOne/AWS-Cloud-Detection-And-Response`(CloudTrail+Stratus+ATT&CK) — [SanayKrishna](https://github.com/SanayKrishna/Mitre-Cloudtrail-Detection), [CasimirTerr](https://github.com/CasimirTerr/cloudtrail-threat-detector), [NosferatuUnitOne](https://github.com/NosferatuUnitOne/AWS-Cloud-Detection-And-Response)
- 범용 LLM 로그 분석기(CloudTrail 전용 아님): `call518/LogSentinelAI`(Pydantic 스키마, OpenAI/Ollama/vLLM, Elasticsearch 연동), `Disha-cloud/Log-analyst`(규칙 탐지 + 로컬 LLM, 인용 로그 라인 대조 검증), `rafiulalamantar/ai-log-analyzer-soc`(FastAPI+Ollama Llama 3.1, ATT&CK 매핑 출력) — [LogSentinelAI](https://github.com/call518/LogSentinelAI), [Log-analyst](https://github.com/Disha-cloud/Log-analyst), [ai-log-analyzer-soc](https://github.com/rafiulalamantar/ai-log-analyzer-soc)
- 학술(오픈소스 아님, 가장 가까운 정량 평가): Adediran·Awuson-David·Ahmed, "Retrieval-Augmented LLM for AWS Cloud Threat Detection and Modelling: CloudTrail MITRE ATT&CK Mapping", CMC 87(2), 2026-03 게재. Gemini 2.5 Pro에 RAG(ATT&CK Cloud, AWS Threat Technique Catalogue 등)를 붙였다. Stratus 기법 44개 중 20개를 실행해 이벤트 1,724개를 얻고, 그중 200개(악성 122, 정상 78)를 표본으로 썼다. RAG 대 LLM-only 결과는 정확도 78% 대 46%, 정밀도 85% 대 69%, 재현율 78% 대 46%, F1 79% 대 45%. 이벤트당 4.1초·$0.00376 대 1.5초·$0.00163. **Sigma·GuardDuty 같은 규칙 기준선은 없고**(향후 과제), 단일 이벤트 분류만 했으며, 코드·데이터는 "요청 시 제공"이다. 정답 라벨은 전문가 1명이 붙였다. 논문 안에서도 F1(79 대 80%)과 오류 비율(60 대 26%)이 어긋난다 — [CMC 논문](https://www.techscience.com/cmc/v87n2/66657/html)

### Inferences
- AiSOC는 기능 범위(수집~조사~MCP)가 이 프로젝트의 상위집합처럼 보이지만, CloudTrail 탐지 정확도를 재지 않았다. "CloudTrail 공격 시나리오에서 규칙 vs LLM vs LLM+MCP를 재현 가능하게 비교"하는 것은 AiSOC와 겹치지 않는 차별점으로 성립한다(중간 확신).
- AiSOC 기본 모델(llama3.2 3B)과 "hosted provider 미검증"이라는 점을 보면, 고성능 호스팅 LLM(Claude 등)을 CloudTrail에 쓰는 성능은 공개된 데이터가 거의 없는 영역이다.
- CMC 논문은 "LLM-only vs LLM+지식 검색"이라는 이 프로젝트의 2·3번 실험군과 구조가 거의 같다. 규칙 기준선(1번 실험군), 다중 이벤트(시퀀스) 탐지, MCP 기반 근거 제공, 코드·데이터 공개 — 이 네 가지를 더하면 논문과도 차별된다. 논문 수치(재현율 46%→78%)는 사전 기대치나 비교 대상으로 인용할 수 있다.
- Wazuh·Tracecat·Elastic은 "이미 탐지된 알림을 LLM이 해석"하는 SIEM/SOAR 중심 구조라, 원본 CloudTrail 이벤트를 직접 판정하는 이 프로젝트와는 층위가 다르다.

### Gaps
- AiSOC 마지막 커밋 날짜, MCP 서버의 툴 목록, ATT&CK 매핑 방식은 README 첫 화면에 없어 확인하지 못했다. "LangGraph 기반 조사 엔진"이라는 서술은 포크 README 검색 스니펫에서만 봤다.
- Elastic Attack Discovery의 현재 구독 등급 요구사항과 Attack Discovery 코드의 정확한 라이선스(x-pack 쪽이 ELv2인지)는 1차 출처로 확인하지 못했다. 사용자 서술대로 "source-available, 유료 기능"이라고 단정하려면 Elastic 라이선스 FAQ를 추가로 확인해야 한다.
- Tracecat의 최신 릴리스 날짜와 공식 AWS 커넥터 목록은 확인하지 못했다.
- SentinelAI, cloudtrail-analyzer, cloud-log-analysis의 라이선스·활동도·평가 여부는 원문을 확인하지 못했다.

## Q2. AWS Labs CloudTrail MCP 서버

### Takeaway
패키지명은 `awslabs.cloudtrail-mcp-server`(PyPI 페이지명 `awslabs-cloudtrail-mcp-server`), 실행은 `uvx awslabs.cloudtrail-mcp-server@latest`다. 툴은 5개(LookupEvents + CloudTrail Lake)이고 모두 **살아 있는 AWS 자격증명과 API**를 전제한다. 로컬·오프라인 CloudTrail JSON 파일을 읽는 기능은 문서에 없으므로 1단계(오프라인 Stratus 데이터)에는 쓸 수 없다.

### Cited Findings
- 설치·실행: `uv` 설치 → `uv python install 3.10` → MCP 설정에 `uvx awslabs.cloudtrail-mcp-server@latest`. 대안으로 `awslabs/mcp` 저장소의 `src/cloudtrail-mcp-server/`에서 `docker build -t awslabs/cloudtrail-mcp-server:latest .` — [awslabs/mcp cloudtrail-mcp-server README](https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server)
- PyPI 프로젝트 페이지: "An AWS Labs Model Context Protocol (MCP) server for cloudtrail" — [PyPI awslabs-cloudtrail-mcp-server](https://pypi.org/project/awslabs-cloudtrail-mcp-server/)
- 툴 5개: `lookup_events`(사용자명·이벤트명·리소스명으로 최근 90일 관리 이벤트 검색, 페이지네이션), `lake_query`(CloudTrail Lake에 Trino 호환 SQL), `list_event_data_stores`, `get_query_status`, `get_query_results`. "사용자 활동 분석", "API 호출 추적"은 기능 설명일 뿐 별도 툴이 아니다 — [README](https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server)
- 자격증명 필수: `aws configure` 또는 환경변수, 설정 예시에 `AWS_PROFILE`. 필요한 IAM 권한은 `cloudtrail:LookupEvents`, `ListEventDataStores`, `GetEventDataStore`, `StartQuery`, `DescribeQuery`, `GetQueryResults` — [README](https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server)
- 제약: Event History는 기본 활성이지만 최근 90일 관리 이벤트만 다룬다. Lake 질의는 CloudTrail Lake를 활성화해야 한다(유료). "LLM 클라이언트와 같은 호스트에서만 로컬 실행 가능"이라는 문구는 실행 위치 제약이지 로컬 파일 지원이 아니다. 지원 중단 공지는 없다 — [README](https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server); [AWS Labs MCP 문서](https://awslabs.github.io/mcp/servers/cloudtrail-mcp-server)

### Inferences
- 1단계(오프라인)에서는 이 서버를 쓸 수 없다. 2단계(샌드박스 계정)에서 "실제 계정 조사용 툴"로만 쓸 수 있다. LookupEvents는 데이터 이벤트(S3 GetObject 등)를 반환하지 않으므로, 데이터 이벤트 기반 Stratus 기법(예: S3 대량 다운로드 계열)은 Lake나 S3 trail 파일을 따로 봐야 한다(README의 "관리 이벤트만" 서술에 근거한 추론).
- 실험 공정성을 생각하면, 1단계에서는 로컬 JSON을 DuckDB 같은 공통 질의 계층에 넣고 세 실험군이 같은 데이터에 접근하게 하는 편이 낫다.

### Gaps
- 툴별 파라미터 이름·타입·최대 결과 수는 README에 없어 확인하지 못했다.
- PyPI 최신 버전 번호와 릴리스 날짜는 확인하지 못했다.

## Q3. MITRE ATT&CK MCP 서버

### Takeaway
MITRE 공식 MCP 서버는 찾지 못했다. 커뮤니티 서버가 여럿 있고, 패키지명까지 원문으로 확인한 것은 `mitre-mcp`(PyPI, Montimage, MIT), `mitre-attack-mcp`(npx, MHaggis, Apache-2.0, 로컬 STIX 파일 지정 가능), `stoyky/mitre-attack-mcp`(pipx git 설치) 세 개다. 셋 다 별 50개 미만의 소규모 프로젝트다.

### Cited Findings
- **Montimage/mitre-mcp**: PyPI `mitre-mcp`, `pip install mitre-mcp`, MIT. mitreattack-python과 "Official MITRE CTI GitHub URLs"에서 받아 `~/.cache/mitre-mcp`에 캐시하고, 조건부 요청(304)으로 갱신한다. 캐시 만료는 설정표에 14일(`MITRE_CACHE_EXPIRY_DAYS`), FAQ에 24시간으로 README 안에서 서로 다르다. 툴 9개: `get_techniques`, `get_technique_by_id`, `get_techniques_by_tactic`, `get_tactics`, `get_groups`, `get_techniques_used_by_group`, `get_software`, `get_mitigations`, `get_techniques_mitigated_by_mitigation`. Enterprise/Mobile/ICS를 지원하고 HTTP 실행이 가능하다. 별 15, 커밋 150, 열린 PR 11개 — [Montimage/mitre-mcp](https://github.com/Montimage/mitre-mcp); [PyPI mitre-mcp](https://pypi.org/project/mitre-mcp/0.1.0/)
- **MHaggis/mitre-attack-mcp**: `npx -y mitre-attack-mcp`(README는 레지스트리를 명시하지 않았으나 npx 실행), Apache-2.0. ATT&CK STIX를 첫 실행 때 받아 7일 캐시하고, `CUSTOM_ATTACK_PATH`로 **로컬 STIX JSON 파일**을 지정할 수 있다. `ATTACK_DOMAIN`은 enterprise/mobile/ics. 툴 22개(`get_technique`, `search_techniques`, `list_techniques_by_platform`, `get_data_sources`, `generate_coverage_layer`, `generate_gap_layer`, `analyze_coverage` 등). Enterprise v19.x 기준 기법 222, 하위기법 475, 전술 15, 데이터 컴포넌트 109. 별 17, 커밋 8 — [MHaggis/mitre-attack-mcp](https://github.com/MHaggis/mitre-attack-mcp)
- **stoyky/mitre-attack-mcp**: `pipx install git+https://github.com/stoyky/mitre-attack-mcp`, 실행 `mitre-attack-mcp [--data-dir]`. mitreattack-python 기반이며 "50+ tools", Navigator 레이어 생성, 행위자·악성코드 귀속, 기법 중복 분석을 제공한다. 라이선스는 페이지에 없다. 별 45, 커밋 22, changelog 최신 v1.0.2 — [stoyky/mitre-attack-mcp](https://github.com/stoyky/mitre-attack-mcp). 제3자가 PyPI에 `iflow-mcp_stoyky-mitre-attack-mcp`로 재포장해 올렸다(원저자 배포 아님) — [PyPI iflow 재포장](https://pypi.org/project/iflow-mcp_stoyky-mitre-attack-mcp/)
- **imouiche/complete-mitre-attack-mcp-server**: 저장소 설명은 "80+ tools", 레지스트리 목록은 "65+ tools"로 서로 다르다. npm `@imouiche/mitre-attack-mcp-server`, PyPI 배포와 MCP Registry 등재를 주장한다(검색 스니펫) — [GitHub](https://github.com/imouiche/complete-mitre-attack-mcp-server); [npm](https://www.npmjs.com/package/@imouiche/mitre-attack-mcp-server)
- **lidless-labs/mitre-mcp**: 알림→기법 매핑, 위협 그룹 프로파일, 탐지 커버리지 분석을 제공한다. 핵심 툴은 자격증명 없이 동작하고, Wazuh·TheHive·MISP 커넥터는 선택이다(검색 스니펫) — [lidless-labs/mitre-mcp](https://github.com/lidless-labs/mitre-mcp)
- 기타: `solomonneas/mitre-mcp`(TypeScript, clone 후 npm) — [LobeHub](https://lobehub.com/mcp/solomonneas-mitre-mcp); PyPI `mitre-mcp-server`(소유자 미확인) — [PyPI](https://pypi.org/project/mitre-mcp-server/); `mukul975/cve-mcp-server`도 27개 툴 안에 ATT&CK 조회를 포함한다 — [mukul975/cve-mcp-server](https://github.com/mukul975/cve-mcp-server)

### Inferences
- 오프라인 재현성을 생각하면 MHaggis `CUSTOM_ATTACK_PATH`처럼 **ATT&CK 버전을 고정한 로컬 STIX 파일**을 쓸 수 있는 서버가 유리하다. 자동 갱신 캐시(Montimage 14일/24시간, MHaggis 7일)를 그대로 두면 실행 시점마다 ATT&CK 버전이 달라져 매핑 정확도 비교가 흔들릴 수 있다.
- MHaggis README가 v19의 "tactic splits"와 구버전 인덱스 재빌드를 언급한다. 정답 라벨(Stratus 기법→ATT&CK ID)을 만든 ATT&CK 버전과 MCP가 쓰는 버전을 맞추지 않으면 매핑 정확도 지표가 왜곡된다(중간 확신, v19 변경 세부는 미확인).
- 세 서버 모두 "기법 조회" 툴이지 "CloudTrail 이벤트→기법 매핑" 툴은 아니다(lidless-labs는 알림 매핑을 주장하나 미확인). 매핑 자체는 LLM이나 별도 규칙이 해야 한다.

### Gaps
- 각 서버의 마지막 커밋 날짜는 페이지에서 확인하지 못했다(유지보수 상태 판단 근거 부족).
- 어느 서버가 `mitre-attack/attack-stix-data` 저장소를 직접 쓰는지 명시한 곳이 없다(Montimage는 "Official MITRE CTI GitHub URLs"라고만 함).
- imouiche, lidless-labs 서버의 툴 목록과 라이선스는 원문을 확인하지 못했다.

## Q4. CVE/NVD MCP 서버

### Takeaway
NVD 계열 MCP 서버는 많고, 대부분 NVD API 키를 **선택**으로 둔다. NVD 한도는 키 없이 30초당 5회, 키가 있으면 30초당 50회다. 원문으로 확인한 대표 서버는 `@cyanheads/nist-nvd-mcp-server`(npm, Apache-2.0, 툴 5개, `NVD_API_KEY` 선택, 자체 속도 조절기)다.

### Cited Findings
- **cyanheads/nist-nvd-mcp-server**: npm `@cyanheads/nist-nvd-mcp-server`, 실행 `npx -y @cyanheads/nist-nvd-mcp-server@latest`(또는 bunx), Apache-2.0. 툴 5개: `nvd_search_cves`, `nvd_get_cve`, `nvd_search_cpes`, `nvd_audit_cpe`, `nvd_get_cve_history`. `NVD_API_KEY`는 선택이다. 내장 pacer가 요청을 큐에 넣어 간격을 강제하고, 403의 Retry-After를 지키며, 키 없이 403이 나면 즉시 실패한다. v0.4.0, 별 1 — [cyanheads/nist-nvd-mcp-server](https://github.com/cyanheads/nist-nvd-mcp-server)
- NVD 한도: 키 없이 rolling 30초당 5회, 키가 있으면 50회(NVD 문구를 인용한 이슈) — [aboutcode-org/vulnerablecode #2011](https://github.com/aboutcode-org/vulnerablecode/issues/2011). NVD는 한도 안이라도 요청 사이에 몇 초 쉬라고 권하고, 키는 대소문자를 구분하며 이메일 1개에 묶이고 7일 안에 활성화해야 한다 — [NVD Start Here](https://nvd.nist.gov/developers/start-here). Yocto는 키 없을 때 6초, 있을 때 0.6초 지연을 적용했다 — [Yocto patch](https://patchwork.yoctoproject.org/project/oe-core/patch/99f519fc8b141137406bf87a9ad273c82cc0236e.1704730354.git.steve@sakoman.com/)
- 그 밖의 서버(검색 스니펫, 원문 미확인):
  - `AlessioMealli/mcp-cve-server`: CVE.org, NVD, OSV, CISA KEV, EPSS. "API 키 불필요", npx로 GitHub에서 직접 실행 — [GitHub](https://github.com/AlessioMealli/mcp-cve-server)
  - `mukul975/cve-mcp-server`: 툴 27개·API 21개(CVE, EPSS, KEV, ATT&CK, Shodan, VirusTotal). GitHub 토큰으로 GitHub API 한도를 시간당 60→5,000회로 올림. `Liohtml/cve-mcp-server`는 설명이 같은 복제본으로 보임 — [mukul975](https://github.com/mukul975/cve-mcp-server), [Liohtml](https://github.com/Liohtml/cve-mcp-server)
  - `K4PXD/cve-mcp-server`(NVD, KEV, EPSS, GitHub advisories, PoC, Metasploit/Nuclei), `PyHackSecGP/cve-mcp`(NVD+KEV+EPSS), `badchars/cve-mcp`(툴 23개, npx, 의존성 2개), `rinadelph/CVE-MCP`(Python, 키 권장), `sockcymbal/nvd-mcp-server`, `KnowledgeRatio/nvd-mcp-func`(Azure Functions 원격, 키 없이 낮은 한도) — [K4PXD](https://github.com/K4PXD/cve-mcp-server), [PyHackSecGP](https://github.com/PyHackSecGP/cve-mcp), [badchars](https://github.com/badchars/cve-mcp), [rinadelph](https://github.com/rinadelph/CVE-MCP), [sockcymbal](https://github.com/sockcymbal/nvd-mcp-server), [KnowledgeRatio](https://github.com/KnowledgeRatio/nvd-mcp-func)

### Inferences
- CloudTrail 이벤트는 대개 IAM·API 남용(자격증명 오용, 설정 변경)이라 CVE 식별자와 바로 연결되는 경우가 드물다. Stratus 기법도 대부분 CVE가 아닌 설정·권한 악용이다. 따라서 CVE MCP가 탐지율·매핑 정확도에 기여할 여지는 작고, 설명 품질이나 맥락 보강 쪽에서만 효과가 있을 수 있다(중간 확신). 실험 설계에서 ATT&CK MCP와 CVE MCP의 기여를 분리해 재야 해석이 가능하다.
- 키 없는 한도(30초당 5회)에서 이벤트마다 CVE를 조회하면 실행 시간이 크게 늘고 403으로 실험이 멈출 수 있다. 무료 키 발급과 로컬 캐시(또는 NVD 데이터 피드 스냅샷)가 재현성에 유리하다.

### Gaps
- NVD 공식 페이지에서 "rolling 30-second window" 문구를 직접 확인하지는 못했다(제3자 인용으로 확인).
- 스니펫으로만 본 서버들의 라이선스·패키지명·마지막 커밋은 확인하지 못했다. 그중 하나를 쓰려면 원문 검증이 필요하다.

## Q5. Sigma·탐지 규칙 MCP 서버, 로컬 CloudTrail 질의(DuckDB/SQL) MCP 서버

### Takeaway
Sigma 쪽에는 SigmaHQ 명의의 pySigma 기반 `sigma-mcp-server`와, **JSON 이벤트에 Sigma 규칙을 직접 평가하는 `evaluate_events` 툴**을 가진 Rust `rsigma-mcp`(timescale/rsigma)가 있다. 로컬 질의 쪽은 MotherDuck의 `mcp-server-motherduck`이 계정 없이 로컬·인메모리 DuckDB를 지원한다. **CloudTrail 전용 + MCP + 완전 오프라인**을 모두 갖춘 서버는 찾지 못했다.

### Cited Findings
- **rsigma-mcp (timescale/rsigma)**: crate `rsigma-mcp` 0.25.0. `rsigma-cli`에 포함되어 `cargo build --release -p rsigma --features mcp`로 빌드하고 `rsigma mcp serve --rules-dir /path/to/rules`로 실행한다. 전송은 stdio, 스모크 테스트는 bearer 인증 Streamable HTTP도 다룬다. 툴 23개 중 Engineer 툴 15개(`parse_rule`, `lint_rules`, `validate_rules`, **`evaluate_events`**, `convert_rules`, `resolve_pipeline`, `list_builtin_pipelines`, `fix_rules`, `reverse_convert`, `tune_rules`, `test_exemplars` 등)는 항상 등록되고, Operate 툴 8개는 데몬 URL을 설정해야 나타난다. `evaluate_events`는 JSON 이벤트를 인라인이나 **파일 경로**로 받아 규칙을 평가한다. README에 CloudTrail 로그소스와 NDJSON 언급은 없다 — [docs.rs rsigma-mcp README](https://docs.rs/crate/rsigma-mcp/latest/source/README.md)
- rsigma는 MIT, 별 약 136(디렉터리 목록 기준). 린터 검사 85개(Sigma v2.1.0 명세 기반)와 SIEM 쿼리→Sigma 역변환 기능이 있다고 한다 — [mcpservers.org](https://mcpservers.org/zh-TW/servers/timescale/rsigma); [Enterprise DNA 목록](https://enterprisedna.co/directories/mcp/timescale-rsigma)
- **SigmaHQ/sigma-mcp-server**: Glama가 "official"로 표시한다. pySigma 기능을 MCP로 노출하고, MIT, stdio, Python ≥3.10 + Poetry, 명령은 `sigma-mcp-server`, 테스트 커버리지 95% 이상과 mypy strict를 요구한다. 목록에 나온 리소스는 Sigma 값 수정자 목록뿐이다 — [Glama](https://glama.ai/mcp/servers/SigmaHQ/sigma-mcp-server)
- Hack.lu 2026 워크숍 소개는 Sigma 공동창업자 Thomas Patzke가 pySigma, Sigma CLI, Sigma MCP 서버를 유지보수한다고 적었다 — [Hack.lu 2026](https://pretalx.com/hack-lu-2026/talk/7GDMQM/)
- **MHaggis/Security-Detections-MCP**: `npx security-detections-mcp`. Sigma, Splunk ESCU, Elastic(그리고 KQL) 규칙 6,500개 이상을 SQLite로 색인하고, `SIGMA_PATHS`·`SPLUNK_PATHS`·`ELASTIC_PATHS`로 로컬 규칙 디렉터리를 지정한다. 확인된 툴은 `get_stats()`, `list_by_mitre_tactic(tactic)`. 별 약 293(SourcePulse) — [MHaggis/mitre-attack-mcp README의 형제 프로젝트 절](https://github.com/MHaggis/mitre-attack-mcp); [SourcePulse](https://www.sourcepulse.org/projects/25270701)
- 개인 프로젝트: 사내 detections-as-code를 공개 규칙 7,000개 이상으로 보강해 ATT&CK 커버리지 공백을 찾는 MCP 서버 — [code2319](https://code2319.github.io/projects/detection-engineering-assistant-mcp-based.html)
- **mcp-server-motherduck**: `uvx mcp-server-motherduck`, MIT. `--db-path :memory:` 또는 로컬 `.duckdb` 파일을 쓰며 토큰은 MotherDuck(`md:`)에만 필요하다. 기본은 읽기 전용이고 `--read-write`로 쓰기를 켠다. `--init-sql`로 DuckDB 보안 설정을 적용할 수 있고, README는 읽기 전용만으로는 제3자 접근에 충분하지 않다고 경고한다. 툴: `execute_query`, `list_databases`, `list_tables`, `list_columns`, `switch_database_connection`(옵션 필요). README에 `read_json` 언급은 없고 "로컬 파일시스템에서 데이터 수집·내보내기"만 적혀 있다 — [motherduckdb/mcp-server-motherduck](https://github.com/motherduckdb/mcp-server-motherduck)
- 로컬 로그 범용 MCP: `w5-6/log-analyze-mcp`(tail·검색·필터·통계·원인 진단, 로컬 Ollama 또는 내장 규칙 엔진, CloudTrail 전용 아님) — [w5-6/log-analyze-mcp](https://github.com/w5-6/log-analyze-mcp); `iampratikdas/mcp_log`(내용 미확인) — [GitHub](https://github.com/iampratikdas/mcp_log)
- "CloudTrail 전용 파싱 + MCP + 오프라인 로컬 파일"을 모두 갖춘 저장소는 검색에서 나오지 않았다 — [검색 결과 중 awslabs/mcp](https://github.com/awslabs/mcp), [ravindraved/cloudtrail-analyzer](https://github.com/ravindraved/cloudtrail-analyzer), [jlhirata88/cloud-log-analysis](https://github.com/jlhirata88/cloud-log-analysis)

### Inferences
- 1번 실험군(Sigma only)은 rsigma `evaluate_events`(또는 rsigma CLI 직접 실행)로 로컬 Stratus CloudTrail JSON에 SigmaHQ의 `cloud/aws/cloudtrail` 규칙을 평가하는 방식으로 오프라인에서 구현할 수 있다. 다만 CloudTrail 필드 매핑 파이프라인이 필요한지는 확인하지 않았다(미확인).
- 1번 실험군을 MCP로 감싸면 "LLM이 Sigma를 호출하는 하이브리드"와 혼동될 수 있다. 기준선은 MCP 없이 결정적으로 실행하는 편이 공정하다.
- 로컬 질의 계층은 DuckDB(MotherDuck MCP의 인메모리 모드)가 가장 가깝다. CloudTrail `Records` 배열을 테이블로 펼치는 일(DuckDB `read_json`)은 사용자가 직접 SQL·뷰로 준비해야 할 가능성이 높다. `read_json`은 DuckDB 자체 기능으로 알려져 있지만 이번 조사에서 MCP 문맥으로 확인하지는 않았다.

### Gaps
- SigmaHQ/sigma-mcp-server의 GitHub 원문(툴 목록, 마지막 커밋, PyPI 배포 여부)은 확인하지 못했다(Glama 목록만 봄).
- rsigma의 라이선스와 CloudTrail 로그소스 지원은 1차 출처로 확인하지 못했다(라이선스는 디렉터리 목록 기준 MIT).
- MotherDuck MCP의 PyPI 패키지명은 README가 "PyPI/MCP registry에 배포"라고만 적어, 정확한 PyPI 이름을 PyPI 페이지로 확인하지는 않았다(실행명은 `mcp-server-motherduck`).

## Q6. 이 프로젝트들이 하지 않는 것 (특히 규칙 기준선과의 재현 가능한 정량 비교)

### Takeaway
조사한 오픈소스·MCP 프로젝트 중 **CloudTrail에서 탐지율·오탐률·ATT&CK 매핑 정확도·비용을 공개하고, 규칙 기준선(Sigma/GuardDuty)과 재현 가능하게 비교한 곳은 없다.** 가장 가까운 CMC 2026 논문도 LLM-only vs RAG만 비교했고 코드·데이터를 공개하지 않았다. "Sigma vs LLM vs LLM+MCP 3군 비교 + 공개 Stratus 데이터 + 코드 공개"는 현재 공백으로 보인다.

### Cited Findings
- AiSOC가 공개한 수치는 알림 감소율과 트리아지 출력 유효성뿐이며, 스스로 "substrate self-consistency measures, not live agent accuracy"라고 밝힌다. 호스팅 LLM 정확도는 "not measured"다 — [beenuar/AiSOC](https://github.com/beenuar/aisoc); [기사](https://pasqualepillitteri.it/en/news/28903/aisoc-open-source-soc-ai-agents-github-en)
- TraceTrail은 자체 합성 4건으로 관련 이벤트 정밀도·재현율만 쟀다. 외부 데이터셋(Stratus 등)과 규칙 기준선이 없고, ATT&CK 매핑도 없다 — [Shanmukha-Y/tracetrail](https://github.com/Shanmukha-Y/tracetrail)
- Wazuh MCP의 평가 하네스는 툴 선택 시나리오 25개이며 결과 수치가 없다 — [gensecaihq/Wazuh-MCP-Server](https://github.com/gensecaihq/Wazuh-MCP-Server)
- CAI 벤치마크는 공격 CTF·사이버 레인지 중심이고, 블루팀 탐지 지표가 없다. 저장소는 아카이브됐다 — [aliasrobotics/cai](https://github.com/aliasrobotics/cai)
- Tracecat README에는 평가 지표가 없다 — [TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat)
- Elastic Attack Discovery 문서는 공개 탐지 지표 없이 LLM 성능 매트릭스로 링크만 건다 — [Elastic docs](https://www.elastic.co/docs/solutions/security/ai/attack-discovery)
- CMC 2026 논문: Stratus 이벤트 200개로 RAG와 LLM-only를 비교했고, 규칙·ML 기준선과 구성요소 ablation은 "향후 과제"로 남겼다. 단일 이벤트 분류만 했고 코드·데이터는 요청 시 제공이다 — [CMC 논문](https://www.techscience.com/cmc/v87n2/66657/html)
- 규칙 기반 CloudTrail→ATT&CK 저장소(SanayKrishna 등)는 규칙·커버리지 수만 내세울 뿐, LLM과 비교하지 않는다 — [SanayKrishna/Mitre-Cloudtrail-Detection](https://github.com/SanayKrishna/Mitre-Cloudtrail-Detection)
- AWS CloudTrail MCP는 로컬 파일을 지원하지 않는다. CloudTrail 전용 오프라인 MCP 서버는 검색에서 나오지 않았다 — [awslabs cloudtrail-mcp-server](https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server)
- Stratus Red Team은 ATT&CK에 매핑된 AWS 공격 기법을 실행하는 Go 바이너리로, 라벨이 붙은 CloudTrail 데이터를 만드는 데 쓰인다 — [DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team)

### Inferences
- 차별화 포인트 후보(확신도 순):
  1. **3군 비교(규칙 / LLM / LLM+MCP)를 같은 공개 데이터에서 재현 가능하게** 실행하고 탐지율·오탐률·ATT&CK 매핑 정확도·비용을 함께 보고한다. 조사 범위 안에서 선례가 없다(높음).
  2. **MCP를 독립변수로 둔 ablation**(ATT&CK MCP만 / CVE MCP만 / 둘 다). CMC 논문은 벡터 RAG를 썼고 MCP 툴 호출 방식의 근거 제공은 정량 평가된 적이 없어 보인다(중간).
  3. **시퀀스·다중 이벤트 탐지**. CMC 논문의 명시적 한계였고, TraceTrail은 조사 범위를 좁게 고정했다(중간).
  4. **오프라인 CloudTrail MCP 계층**(로컬 JSON→DuckDB→MCP)은 그 자체로 작은 기여물이 될 수 있다(중간, 다만 DuckDB MCP로 상당 부분 대체 가능).
- 비교 대상 선정: AiSOC는 "가장 큰 OSS 경쟁자"로 언급하되 정확도 비교 상대로는 부적절하다(측정 없음). 정량 비교 상대로는 CMC 논문 수치를 인용하는 것이 타당하다.
- 위험 요소: 공개 Stratus 데이터는 거의 공격 이벤트이고 정상 트래픽이 부족하다. 오탐률을 의미 있게 재려면 정상 이벤트를 따로 마련해야 한다(CMC 논문도 정상 78개를 따로 마련했고 "운영 다양성을 반영하지 못한다"는 한계를 적었다).

### Gaps
- 상용·비공개 제품(Panther AI, Datadog Bits AI, AWS Security Incident Response 등)의 평가 공개 여부는 범위 밖이라 조사하지 않았다.
- arXiv 등 다른 학술 연구에 규칙 기준선과 비교한 CloudTrail LLM 실험이 있는지는 이번에 체계적으로 검색하지 않았다(CMC 논문 1편만 확인). 문헌 담당 조사와 교차 확인이 필요하다.
- 공개 Stratus CloudTrail 데이터셋의 존재·형식·라벨 품질은 이 노트의 범위 밖이다.
