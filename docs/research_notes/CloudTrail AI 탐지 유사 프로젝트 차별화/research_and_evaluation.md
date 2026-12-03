# 로그 기반 위협 탐지·ATT&CK 매핑에서 LLM/LLM 에이전트 평가 선행연구 (2023–2026.11)

> 조사일: 2026-11-01. 범위: CloudTrail(Sigma 단독 / LLM 단독 / LLM+MCP 도구) 3-arm 비교 실험 설계에 필요한 선행 결과, 벤치마크 설계, 방법론 함정.
> 출처 등급 표기: **[PR]** 동료심사 논문, **[Preprint]** arXiv 등 심사 전, **[Vendor]** 벤더·제휴 발표, **[Repo]** 개인/비공식 GitHub, **[Docs]** 1차 도구 문서. "(스니펫만)"은 검색 요약만 보고 원문을 열지 못한 항목이다.

## Q1. CloudTrail·보안 로그에서 LLM 위협 탐지 성능, 특히 룰 기반 기준선 대비 (탐지율·FP·비용)

### Takeaway
CloudTrail + Stratus Red Team으로 LLM을 직접 평가한 동료심사 연구는 사실상 1편(CMC 2026, 200 이벤트)뿐이고, 여기에도 Sigma/룰 기준선은 없다. 룰과 LLM을 같은 데이터에서 맞붙인 공개 자료는 소규모 비공식 저장소 하나인데, 결과는 Sigma가 정밀도·FP에서 크게 앞서고 범용 소형 LLM은 FP를 대량으로 냈다.

### Cited Findings
- **[PR] Adediran, Awuson-David, Ahmed, "Retrieval-Augmented LLM for AWS Cloud Threat Detection and Modelling: CloudTrail MITRE ATT&CK Mapping", *Computers, Materials & Continua* 87(2), 2026-03-12 게재 (DOI 10.32604/cmc.2026.077606)** — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 데이터: Stratus Red Team AWS 기법 44개 중 20개를 샌드박스 계정에서 실행해 CloudTrail 1,724건 수집, 그중 200건(악성 122 / 정상 78, ATT&CK 기법 9개·전술 8개·AWS 서비스 9개)을 계층 표본추출(seed 42). — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 라벨링: 악성 이벤트는 **"stratus-red-team" user-agent 표식으로 식별**, 정상은 SDK/CLI/콘솔 호출(DescribeRouteTables, PutObject, GetBucketAcl 등). 정상 이벤트가 샌드박스에서 나왔는지 실환경에서 나왔는지 불분명. 초록은 "90% inter-annotator agreement"라 하지만 본문에는 주석자가 1명만 기술됨(내부 불일치). — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 모델·RAG: Gemini 2.5 Pro(이벤트→검색 질의 생성 후 분류), 임베딩 text-multilingual-embedding-002, Vertex AI RAG. 코퍼스는 ATT&CK Enterprise Cloud 매트릭스·AWS Threat Technique Catalog·위협 보고서·블로그(1024토큰 청크, 256 오버랩). **Sigma 룰은 코퍼스에도 기준선에도 없음.** top-k 미보고. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 결과(RAG vs RAG 없는 Gemini 2.5 Pro): Accuracy 78% vs 46%, Precision 85% vs 69%, Recall 78% vs 46%, F1 79% vs 45%. 정상 이벤트 정확도 87.2% → **FP율 12.8%**. F1을 79%와 80%로 섞어 보고. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 전술별 정확도: Credential Access·Persistence·Privilege Escalation·Collection·Initial Access 100%, Discovery 87%, Defense Evasion 66.7%, Exfiltration 57.1%; 8건 "Unmapped". 헤드라인 정확도가 기법 단위인지 전술 단위인지 명시 안 됨. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - 비용: RAG 이벤트당 4.1초·$0.00376, 기준선 1.5초·$0.00163(약 2.7× 지연, 2.3× 비용). "상용 SIEM과 비교 가능"이라는 주장은 직접 비교 없이 한 말. 반복 실행·temperature 미보고. 데이터는 "요청 시 제공", 코드 공개 언급 없음. 저자 자신이 단일 이벤트 분류(시간·다중 이벤트 상관 없음), 샌드박스 데이터, 오류의 26%(다른 곳에서는 60%)가 검색-생성 간극이라고 한계를 밝힘. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
- **[Repo] LevaAverGit/llm-log-anomaly-detection (MIT, 2026 추정, 비심사)** — Sigma 대 LLM을 같은 라벨 코퍼스에서 비교. 231 분석 단위, 사고 22건(9.5%), 출처 linux_auth·windows_security·**cloud_audit**·nginx_access, 배경 트래픽 일부 합성. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
  - Sigma: P 0.95 / R 0.82 / F1 0.88 / **FP 4.3 per 1,000 단위**, 탐지한 18건 모두 ATT&CK 기법 정답. gemma3(Ollama) v1: P 0.24 / R 0.91 / F1 0.38 / **FP 277.1 per 1k**; v3(ATT&CK 맥락 추가): P 0.16 / R 1.00 / FP 515.2 per 1k. 룰∪LLM 합집합은 LLM v3와 동일(FP 전부 상속) → 저자는 "합집합은 잘못된 결합기, LLM은 룰이 음성 판정한 단위의 2차 의견으로만". Qwen2.5 7B F1 0.76/0.70, DeepSeek-R1 7B 0.55/0.64. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
  - 저자 명시 한계: 시그니처 계열 클래스는 룰이 매칭하는 바로 그 아티팩트로 라벨링되어 "구조상 룰이 질 수 없음"; 9.5% 기저율은 실제 SOC(<1%)보다 훨씬 높아 FP/1k가 낙관적; temperature 0에서도 LLM 출력 비결정적이라 헤드라인 표는 커밋된 캐시 기준; 7–8B 로컬 모델만. 금전 비용 미보고. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
- **[Vendor] FRM-Agent (TrendAI × 토론토대 MScAC)** — CloudTrail 이벤트를 분류하는 게 아니라 CloudTrail 탐지 필터를 생성. 전문가 작성 필터 286개 대비 2회 시도 안에 79%를 재현 또는 상회했다고 보고, 실제 CloudTrail 로그 매칭 동등성 + LLM judge로 평가. 게시일 미확인, 비심사. — [U of T MScAC 뉴스](https://mscac.utoronto.ca/news/automating-cloud-threat-detection-with-ai-hongcheng-wei-and-trendai-accelerate-security-engineering/)
- **[Vendor] Datadog** — LLM으로 CloudTrail 탐지를 평가한 Datadog Security Labs 글은 찾지 못함. 대신 악성 PR 탐지에서 초기 프로토타입 FP율 >10%를 분석가 트리아지 라벨로 프롬프트를 조정해 0.03%까지 낮췄다고 보고(정확도 >99.3%, 수백 개 PR). 2단계(필터→조사) 파이프라인이 690개 diff에서 FP를 17→0으로 줄임. — [Datadog 블로그](https://www.datadoghq.com/blog/engineering/malicious-pull-requests/)
- **[Preprint] Alert-Bench (Virginia Tech·Google·NC State, arXiv 2610.10608, 2026-10-07)** — CloudTrail은 아니지만 "알림 단위 escalate/dismiss" 판정의 비용·FP 수치를 줌: AIT-LDSv2를 Wazuh SIEM에 재생, 1,247 알림(공격 225 ≈18%). GPT-4.1 기준 Direct-Prompt F1 0.744(R 0.596)가 연구된 추론 방식 중 최고였고, 방식별 F1 0.371–0.744, FNR 40.4–70.2%. 알림당 약 5k–33k 토큰, **$0.016–$0.107/alert**(GPT-4.1). 저자 제안 시스템(Aida)은 F1 0.958, FNR 3.1%, 알림당 약 $0.109. — [arXiv HTML](https://arxiv.org/html/2610.10608v1)

### Inferences
- 이 프로젝트의 3-arm(Sigma / LLM / LLM+도구) 설계는 CMC 2026이 빠뜨린 룰 기준선과 LevaAverGit이 빠뜨린 도구 arm·클라우드 특화를 동시에 채운다. 차별화 포인트로 쓸 만하다.
- 두 선행 자료 모두 "LLM FP율"이 핵심 약점으로 나왔다(12.8% FP율; 277–515 FP/1k). 실험의 1차 지표를 탐지율보다 **FP/1k 정상 이벤트**와 정밀도로 두는 편이 기존 결과와 비교 가능성이 높다.
- CMC가 user-agent 표식으로 라벨을 붙였다는 사실은, 같은 표식이 LLM 입력에 남아 있었다면 성능이 부풀었을 수 있음을 뜻한다(논문이 입력에서 제거했는지 확인 불가). Q5의 누수 항목 참고.

### Gaps
- CMC 논문의 표가 이미지라 표 내부 수치를 검증하지 못함. 입력에서 user-agent를 제거했는지 미확인.
- LevaAverGit의 정확한 Sigma 룰 목록, 원시 이벤트 수, 프롬프트 단위(라인/윈도우) 미확인.
- FRM-Agent 원 논문·게시일 미확인.
- Elastic Security Labs, Google(Sec-Gemini 등)의 CloudTrail LLM 탐지 평가는 이번 세션에서 검색하지 못함.

## Q2. LLM의 행위/텍스트 → MITRE ATT&CK 기법 매핑 정확도 (기법 vs 전술, 채점 방식)

### Takeaway
기법(technique) 단위 정확 매핑은 최상위 모델도 F1 약 0.6 수준이고 소형 모델은 0.15–0.5에 그친다. 전술(tactic) 단위는 더 높게 나오는 경향이 있다. 채점은 대부분 기법 ID 집합에 대한 F1/Jaccard이며 하위기법을 상위로 접어(collapse) 계산하는 경우가 많다. 2026년 ATT&CK v19 개편으로 ID 자체가 바뀌어 정답 버전 고정이 필수가 됐다.

### Cited Findings
- **[Preprint] CTIBench CTI-ATE (Alam et al., arXiv 2406.07599, v1 2024-06-11, v3 2024-11-11)** — 입력: MITRE ATT&CK의 악성코드 설명 60건(2024년 보고 30, 이전 30), 정답 397개 고유 기법. **하위기법 제외(상위 기법으로 접음)**, 프롬프트에 Enterprise 기법 ID 전체 목록 제공. 지표는 본문 4.2절은 Micro-F1, 표 1 머리글은 Macro-F1로 **논문 내부 불일치**. — [arXiv HTML v3](https://arxiv.org/html/2406.07599v3)
  - 점수: GPT-4 0.6388, Llama3-70B 0.4720, Gemini-1.5 0.4612, GPT-3.5 0.3108, Llama3-8B 0.1562. — [arXiv HTML v3](https://arxiv.org/html/2406.07599v3); [프로젝트 페이지](https://maveryn.github.io/cti-bench/)
  - 지식 컷오프 전/후: GPT-4 0.6542/0.6208, GPT-3.5 0.3420/0.3333, Gemini-1.5 0.4360/0.5263, Llama3-70B 0.4934/0.4297, Llama3-8B 0.1813/0.1366. 저자는 차이가 "대체로 유의하지 않다"고 봄. — [arXiv HTML v3](https://arxiv.org/html/2406.07599v3)
  - 게재처: NeurIPS 2024 D&B로 알려져 있으나 열람한 arXiv 페이지에서 확인 못 함(미검증).
- **[Preprint] CTI-REALM (Microsoft, arXiv 2603.13517 v2, 2026-03-17)** — 탐지 룰 생성 벤치마크의 하위 체크포인트 C1(가중치 0.075)으로 **에이전트가 식별한 ATT&CK 기법 집합과 정답 집합의 Jaccard 유사도**를 사용. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
- **[Preprint] CyberSOCEval (Meta·CrowdStrike, arXiv 2509.20166, 2025-09)** — 위협 인텔 추론 문항에 공격 체인을 ATT&CK에 매핑하는 문제가 포함되고, 다중정답 객관식에 **완전일치(exact match)** 정확도로 채점(부록에 부분점수용 Jaccard 병기). 위협 인텔 정확도 약 43–53%(무작위 약 1.7%). — [arXiv HTML](https://arxiv.org/html/2509.20166v1)
- **[Preprint] Rule-ATT&CK Mapper (RAM), Wudali et al., arXiv 2502.02337, 2025-02-04** — Splunk Security Content의 SIEM 룰을 ATT&CK 기법에 매핑하는 다단계 프롬프트 체인(사전학습·미세조정 없음). GPT-4-Turbo가 최고, "외부 맥락 지식"이 도메인 과제에 중요하다는 ablation. 초록에는 정량 수치 없음. — [arXiv abs](https://arxiv.org/abs/2502.02337)
  - (스니펫만) 기법·하위기법 설명의 텍스트 유사성이 환각을 일으키고, 높은 recall을 위해 약 k=11개 기법을 추천할 때 최적이라고 보고. — [arXiv PDF](https://arxiv.org/pdf/2502.02337)
- **[Preprint] CVE → ATT&CK 매핑 (arXiv 2607.25572, 2026-07-28)** — MITRE CTID 전문가 매핑 1,207 CVE 골드셋. 분류기 recall@5 0.673±0.019. **LLM 생성 라벨의 전문가 일치도 약 0.39**, LLM 라벨 확장은 어떤 규모에서도 신뢰할 개선 없음(약 1,000건 추가 시 희귀 기법 macro-F1 0.04 하락). 이전의 "개선"은 작은 테스트 분할에서 체크포인트 선택 잡음이었다고 결론. — [arXiv abs](https://arxiv.org/abs/2607.25572)
- (스니펫만) **취약점 설명 → ATT&CK** F1 37%(GPT-3.5)~63%(Gemini 2.5). 스니펫이 잘려 조건 불명. — [ResearchGate](https://www.researchgate.net/publication/395763862_Mapping_Vulnerability_Description_to_MITRE_ATTCK_Framework_by_LLM)
- (스니펫만) 2023년 연구에서 GPT-3.5 직접 사용 시 ATT&CK 전술 예측 정확도 0.44, 미세조정 소형 모델이 더 나았음. — [arXiv 2306.14062](https://arxiv.org/pdf/2306.14062)
- (스니펫만, 2차 인용) 허니팟 SoK가 인용: 미세조정 BERT(LogPrécis)는 명령어 세션에 **전술** 라벨을 90%+ 정확도로, GPT-4 기반 접근은 로그 **기법** 라벨링 72.46%. 원 논문 미확인. — [arXiv 2510.25939](https://arxiv.org/pdf/2510.25939)
- **[Docs/1차] ATT&CK 버전 드리프트 실례** — Stratus Red Team 문서는 `aws.defense-evasion.cloudtrail-stop`을 전술 Defense Evasion, 기법 **T1562.008**(Impair Defenses: Disable Cloud Logs)로 매핑. — [Stratus 문서](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/). 같은 행위를 탐지하는 현재 SigmaHQ 룰(`aws_cloudtrail_disable_logging.yml`, eventName StopLogging/UpdateTrail/DeleteTrail)은 태그가 **`attack.defense-impairment`, `attack.t1685.002`** (룰 modified 날짜는 2022-10-09로 그대로). — [SigmaHQ raw](https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml)
- **ATT&CK v19 개편** — Defense Evasion 열이 Stealth(TA0005)와 Defense Impairment(TA0112)로 분리. — [Sophos 블로그](https://www.sophos.com/blog/mitre-enterprise-attack-grew-15th-tactic-practical-dfir-field-guide); [ATT&CK TA0112](https://attack.mitre.org/tactics/TA0112). T1562와 하위기법이 폐기(revoke)되고 T1685 등으로 이동했다는 주장은 LinkedIn 게시물 기반이라 미검증. 릴리스일은 포럼이 2026-04-28이라 하나 2026-04-06자 기사도 v19를 다뤄 날짜가 충돌함. — [NHI 기사](https://nhimg.org/articles/mitre-attck-v19-splits-defense-evasion-into-clearer-soc-signals/)

### Inferences
- 실험의 ATT&CK 매핑 정확도는 (a) 전술 일치, (b) 상위 기법 일치(하위기법 접기, CTIBench 방식), (c) 하위기법 정확 일치의 3단계로 따로 보고하는 것이 선행연구와 비교하기 쉽다. 다중 라벨이면 CTI-REALM처럼 Jaccard, 단일 라벨이면 top-1 정확도.
- **정답 ATT&CK 버전을 하나로 고정**(예: Stratus 문서가 쓰는 구 ID 또는 v19)하고, 다른 버전 ID를 낸 응답을 정답 처리할지 크로스워크 규칙을 사전 등록해야 한다. 그러지 않으면 Sigma arm(v19 태그)과 LLM arm(학습 시점 ID, 대개 v19 이전)이 버전 차이만으로 점수가 갈린다. MCP ATT&CK 조회 도구가 어느 버전을 서빙하는지도 고정해야 한다.
- CTIBench 기준으로 기법 단위 F1 0.6 안팎이 최상위 모델의 "텍스트 → 기법" 수준이므로, 원시 CloudTrail JSON → 기법은 이보다 낮을 수 있다(근거: 입력이 더 구조적이지만 맥락이 적음; 직접 검증된 수치는 없음).

### Gaps
- **MITRE TRAM**의 정량 결과는 이번 세션에서 검색·확인하지 못함.
- CloudTrail 이벤트 → ATT&CK 기법 정확도를 기법/전술 단위로 나눠 보고한 연구는 CMC 2026(전술별만) 외에 찾지 못함.
- RAM의 기법 단위 recall/precision 수치는 원문을 열지 못해 미확인.

## Q3. 에이전트형 조사 벤치마크: ExCyTIn-Bench, CyberSOCEval, 2025–2026 SOC 에이전트 벤치마크의 설계와 재사용 가능한 요소

### Takeaway
기존 벤치마크는 (1) 질의응답형 조사(ExCyTIn), (2) 객관식 보고서 이해(CyberSOCEval), (3) 탐지 룰 생성(CTI-REALM), (4) 알림 트리아지(Alert-Bench) 네 갈래다. 모두 Azure/엔드포인트/네트워크 데이터이며 AWS CloudTrail 기반은 없다. 단독 프로젝트가 가져올 만한 것은 "그래프·타임스탬프 기반 정답", "부분점수 보상", "고정된 MCP 도구 인터페이스", "FNR과 조사 부담을 함께 보는 지표"다.

### Cited Findings
- **ExCyTIn-Bench (Microsoft 등; arXiv 2507.14201, 2025-07; [PR] ICML 2026, PMLR v306)** — [ICML](https://icml.cc/virtual/2026/poster/66310); [PMLR](https://proceedings.mlr.press/v306/wu26bd.html)
  - 환경: 가상 Azure 테넌트("Alpine Ski House")의 Sentinel 등 로그 테이블 57개(일부 59개로 표기), 다단계 공격 8건, 44일치 DB, MySQL Docker(InterCode 방식). PII는 일관된 대체값으로 치환해 조인 유지. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - 정답 생성: 알림·엔터티 이분 그래프를 만들고 시작 알림+엔터티 → 끝 엔터티를 질문/정답으로, 최단 경로를 단계별 참조 풀이로 사용. 후보 7,542문항 중 589문항 테스트셋, 경로 겹침 점수로 train/test 중복 억제. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - 보상: 최종 정답 1점(GPT-4o judge 기본, 문자열 매칭 옵션). 오답이면 중간 단계를 뒤에서부터 확인해 단계마다 γ=0.4로 할인된 부분점수. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - 도구: "SQL 실행"과 "답 제출" 두 행동만. 최대 25단계(기타 실험 15), 출력 15행·10만 자 상한, 스키마 미제공. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - 결과: 13개 모델, o4-mini 0.368 최고, GPT-4.1 0.338, Phi-4 0.085, 평균 0.249. GPT-4o 기준 Base 0.26 → ReAct 0.354 → Expel 0.390. ICML 판 초록은 최고 0.606을 보고(버전 간 차이). 보상과 질의 성공률 상관 0.86. temperature 0, 반복 실행 분산 미보고. — [arXiv HTML](https://arxiv.org/html/2507.14201v1); [arXiv abs](https://arxiv.org/abs/2507.14201)
  - **알림 전용 DB 0.459 > 원시+알림 0.260 > 원시 전용 0.213** — 원시 로그가 많을수록 점수 하락. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - 공개: arXiv는 "Code and data coming soon", 언론은 GitHub 공개를 보도. 저장소 URL은 이번 세션에서 미확인. — [Verdict](https://www.verdict.co.uk/microsoft-open-source-tool-ai-cyber-i/)
- **CyberSOCEval (Meta·CrowdStrike, arXiv 2509.20166, 2025-09-15 작성 / 09-24 게시, CyberSecEval 4 일부, [Preprint])** — [arXiv HTML](https://arxiv.org/html/2509.20166v1); [보도자료](https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-and-meta-deliver-new-benchmarks-evaluation-ai)
  - 악성코드 분석: CrowdStrike Falcon Sandbox(Hybrid Analysis) JSON 보고서 기반 609문항, 정답 최대 10개. 위협 인텔: 보고서 45개(페이지를 이미지로 제공) 기반 588문항. 모두 다중정답 객관식, 완전일치 채점. — [arXiv HTML](https://arxiv.org/html/2509.20166v1)
  - 정확도: 악성코드 약 15–28%(무작위 약 0.63%), 위협 인텔 약 43–53%. 추론 모델(o3, DeepSeek-R1)은 코딩·수학만큼 이득이 없음. 문항 생성에 Llama 3/4만 써서 해당 모델 점수가 부풀었을 수 있음을 저자가 인정. — [arXiv HTML](https://arxiv.org/html/2509.20166v1)
  - 비판: OrgForge-IT는 CyberSOCEval이 워크플로를 "대체로 객관식 프롬프트로 축소"한다고 지적(스니펫만). — [arXiv 2603.22499](https://arxiv.org/pdf/2603.22499)
- **CTI-REALM (Microsoft Security AI, arXiv 2603.13517, 2026-03, [Preprint])** — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2); [MS Research](https://www.microsoft.com/en-us/research/?p=1166851)
  - 공개 CTI 보고서 37개 기반 에뮬레이션 공격, Linux·AKS·Azure, 로그 소스 12개(MDE, Azure Monitor, Azure AD). **AWS/GCP 일반화 불명이라고 저자 명시.** 25/50문항 세트. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
  - 도구 8개: list_cti_report_tags, get_cti_reports_by_tag, list_kusto_tables, get_table_schema, execute_kql_query, **get_mitre_techniques, search_sigma_rules**, submit_detection(부록에서 이름 불일치). — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
  - 보상: 체크포인트 35%(CTI 관련성 LLM judge, ATT&CK 기법 Jaccard, 데이터 소스 Jaccard, 2회 이상 질의 성공) + 정답 65%(KQL F1 + Sigma 품질 LLM judge). KQL F1은 이벤트 라벨이 아니라 필드 정규식 일치로 TP 판정. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
  - 16개 모델 중 Claude Opus 4.6(High) 0.637, Opus 4.5 0.624. 높은 reasoning effort가 medium보다 낮음("overthinking"). — [MS Research](https://www.microsoft.com/en-us/research/?p=1166851); [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
- **Alert-Bench (arXiv 2610.10608, 2026-10-07, [Preprint])** — AIT-LDSv2 재생, 알림 1,247개(공격 약 18%, 원 분포 유지), 이벤트 기반 정답(AIT-ADS)은 조사 중 숨김. 알림 단위 판정. 도구는 **고정 MCP SIEM 인터페이스**(규칙/호스트/시간별 알림 조회, 엔터티 이벤트 검색, 알림 집계, 패턴 분석) + 호스트 인벤토리. 지표: P/R/F1, FNR, **Investigation Load**(분석가에게 넘긴 비율), NPV, 토큰, 도구 호출 수, 지연. — [arXiv HTML](https://arxiv.org/html/2610.10608v1)
- **[Vendor/2차] SIABench (Concordia·DRDC, 2026-03)** — Simbian 블로그 전언: 11개 모델, 사고 25건·트리아지 135건, 트리아지는 최고 96%이나 전체 사고는 25건 중 8건만 끝까지 해결. 원 논문 미확인. — [Simbian 블로그](https://simbian.ai/blog/ai-soc-agent-alert-triage-evidence)
- **[Vendor] Simbian 100건 벤치마크** — 상위 모델 61–67%, 자사 에이전트 72%(자사 발표). — [Simbian 블로그](https://simbian.ai/blog/the-first-ai-soc-llm-benchmark)

### Inferences
- 재사용 가능한 설계 요소(단독 프로젝트 규모):
  - **정답 = Grimoire/Stratus 실행 UUID로 묶인 이벤트 집합**: ExCyTIn의 그래프 정답만큼 정교하진 않지만, "기법 실행 1회 = 사고 1건"이라는 명확한 사고 단위를 준다.
  - **부분점수**: 사고 단위 탐지(1점) + 기법 정확도(전술/기법/하위기법 단계 점수) — ExCyTIn의 단계 할인, CTI-REALM의 Jaccard 체크포인트를 축소 적용.
  - **고정 도구 인터페이스**: Alert-Bench·CTI-REALM처럼 MCP 도구 목록·버전·응답 형식을 고정하고 도구 호출 수·실패 수를 지표로 기록.
  - **FNR과 부담 지표를 쌍으로**: Alert-Bench처럼 "모두 기각"하는 퇴화 전략이 좋아 보이지 않도록 FNR과 알림량(FP/1k)을 함께 보고.
- 객관식 완전일치(CyberSOCEval)보다 자유응답 + 결정적 채점(ID 문자열 매칭)이 이 실험에 맞다. LLM judge를 쓰면 judge 모델·프롬프트·디코딩을 고정해야 한다(Q5).

### Gaps
- ExCyTIn-Bench 공개 저장소 URL·라이선스 미확인.
- CyberSOCEval 모델별 점수는 그림에만 있어 미확인.
- SIABench·OrgForge-IT 원문은 열지 못함.

## Q4. 도구 사용·RAG·MCP 보강이 순수 LLM보다 보안 과제 정확도를 높이는가, 언제 해가 되는가

### Takeaway
RAG/도구 보강은 대체로 정확도를 올린다(CloudTrail RAG +32%p 정확도, CTI 도구 +0.08–0.15 보상). 다만 검색 설계에 따라 오히려 떨어지기도 하고, 빈 도구 결과에 이은 조기 기각, 질의 오류, 원시 데이터 과다(컨텍스트 팽창), 로그 필드를 통한 프롬프트 인젝션이 반복적으로 관찰된다. MCP 자체를 순수 LLM과 정면 비교한 보안 연구는 찾지 못했다.

### Cited Findings
- **향상 근거**
  - [PR] CloudTrail RAG(ATT&CK·AWS 위협 카탈로그 검색): 정확도 46%→78%, F1 45%→79%, 대신 비용 2.3×·지연 2.7×. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - [Preprint] CTI-REALM 도구 ablation(전체 vs 최소, CTI-REALM-25): Opus 4.6 0.613 vs 0.536(+0.077), Opus 4.5 0.612 vs 0.462(+0.150), GPT-5(Med) 0.545 vs 0.412(+0.134), GPT-5.2 +0.078, GPT-5.1 +0.117. 단 결론부는 "0.019–0.038 개선"이라 해 **표와 모순**. 시드된 메모리 맥락이 소형-대형 모델 격차의 33%를 메움. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2); [MS Research](https://www.microsoft.com/en-us/research/?p=1166851)
  - [Preprint] ExCyTIn: GPT-4o Base 0.26 → ReAct 0.354 → Expel 0.390; o3-mini는 ReAct/Expel 이득 거의 없음. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - (스니펫만) CyberRAG: 공격 분류 정확도 RAG 없이 84.75% → 94.92%(LLaMA3.1 8B). — [arXiv 2507.02424](https://arxiv.org/pdf/2507.02424); 보안 정책→API 호출 변환에서 RAG가 평균 F1 약 +22%p. — [arXiv 2506.04838](https://arxiv.org/html/2506.04838v1)
- **해가 되거나 효과가 없는 근거**
  - (스니펫만) 하이브리드 RAG 전체 구성이 사전 포맷된 맥락 제공보다 낮음(약 62–67% vs 81–84%) → 검색 설계가 결과를 크게 좌우. — [arXiv 2510.27080](https://arxiv.org/pdf/2510.27080); 펜테스트 RAG 벤치마크에서 모델별로 이득이 들쭉날쭉. — [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S2667305326000566)
  - [PR] CMC 2026 자체 오류 분석: 오류의 26%(다른 곳 60%)가 검색-생성 간극, 지식베이스가 Route53Resolver 같은 신규 서비스를 못 덮음. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
  - [Preprint] Alert-Bench: **검색 결과가 비면 공격 알림을 기각**하는 경향이 강함 — ReAct는 "기록 없음" 조사에서 공격의 98.6%를 기각. 같은 컨텍스트 자기검토는 순손실(Self-Refine 16건 수정·79건 파괴, CoVe 25건 수정·132건 파괴). 단순 Direct-Prompt가 연구된 방식 중 F1 최고(0.744), Self-Consistency·CoVe는 토큰 5–6배. — [arXiv HTML](https://arxiv.org/html/2610.10608v1)
  - [Preprint] ExCyTIn: 스키마를 몰라 질의 오류·빈 결과가 흔하고 보상이 질의 성공률과 0.86 상관; 원시 로그를 더 줄수록 점수 하락(0.459→0.260→0.213); 성공 궤적으로 미세조정한 GPT-4o가 보류 사고에서 0.364→0.091로 하락. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - [Preprint] CTI-REALM: 상위 모델이 단계 30–37, 샘플당 약 44–52만 토큰(Opus 4.5/4.6, Sonnet 4.5) vs GPT-4.1 약 12만. GPT-4.1은 질의 실행 체크포인트 0.02. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
  - (스니펫만) MCP 기반 파이프라인 논문: RAG는 생성 시 식별자·점수를 지어내는 실패가 있고, MCP 경계 검색은 이를 없애는 대신 초기 단계 의미 오류가 결정적으로 전파되는 다른 실패를 낳는다는 정성적 주장(정량 비교 아님). — [arXiv 2607.08288](https://arxiv.org/html/2607.08288v1)
- **로그 내용을 통한 프롬프트 인젝션**
  - [Preprint] "Poisoning the Watchtower" (DigitalOcean·ASU, arXiv 2605.24421, 2026-05-23): 원격·무자격 공격자가 user_agent, http_uri, payload, dns_query, auth_user, raw_message를 조작. 합성 SIEM 로그(CIC-IDS2017·UNSW-NB15 모델), gpt-4o-mini, temperature 0, 조건당 200건. 분류 과제에서 직접 지시 무시형 0%, **페르소나 하이재킹 68%**(제약 출력 적용 후에도 33%), 요약에서 맥락 조작 96%. 평균 성공률: 순진한 프롬프트 26.6% → 구조화 17.3% → 키워드 정화 13.2% → 제약 출력 11.8%. 권고: 원시 로그는 적대적 입력으로 취급, 필드 출처와 지시 채널 분리, 정상 판정 시 근거 필드 인용 강제, 고위험 탐지에서 LLM은 자문용. — [arXiv HTML](https://arxiv.org/html/2605.24421)
  - (스니펫만) 네트워크 로그 수동 인젝션 연구: 모델·공격 유형 평균 성공률 83.4%. — [arXiv 2607.14493](https://arxiv.org/html/2607.14493v1)
  - (2차, 벤더) Azure Prompt Shield가 로그 삽입 페이로드 32개 중 1개만 탐지. — [NeuralTrust 블로그](https://neuraltrust.ai/blog/ai-soc-prompt-injection)

### Inferences
- CloudTrail에서 공격자가 통제하는 필드(userAgent, requestParameters 안의 리소스 이름·세션 이름, errorMessage 등)는 인젝션 통로가 된다. 이 경로는 Poisoning the Watchtower가 user_agent로 보인 것과 같은 구조다(CloudTrail 실증은 없음). LLM arm과 LLM+MCP arm 모두 **인젝션 페이로드를 심은 소규모 하위셋**을 추가하면 "도구가 공격면을 넓히는가"를 측정할 수 있다.
- LLM+MCP arm에서 "ATT&CK/CVE 조회 결과 없음 → 정상 판정" 패턴(Alert-Bench의 조기 기각)이 생기는지 따로 세어야 한다. 도구 호출 수, 실패·빈 응답 수, 빈 응답 뒤 판정 분포를 로깅할 것.
- CVE 조회 도구는 CloudTrail 탐지와 연결고리가 약하다. 대부분의 Stratus AWS 기법은 CVE가 아니라 API 오남용이기 때문이다(추론; Stratus 기법 목록 대조 필요). 도구가 결과를 못 내고 컨텍스트만 늘리는 "부담 도구"가 될 수 있으니, ATT&CK 단독 도구 / ATT&CK+CVE 도구로 하위 ablation을 두면 해석이 쉬워진다.

### Gaps
- MCP 도구 보강 vs 순수 LLM을 보안 탐지 과제에서 정량 비교한 동료심사 연구는 찾지 못함.
- CloudTrail 필드를 이용한 프롬프트 인젝션 실증 연구는 찾지 못함.

## Q5. 방법론적 함정: 오염, 라벨 누수, 기저율, 컨텍스트 한계, 비결정성, 탐지 단위, 비용 측정

### Takeaway
이 실험에서 가장 치명적인 함정은 **Stratus가 남기는 `userAgent: stratus-red-team_<UUID>` 표식**과 **"eventName 하나 = 기법 하나" 구조**로 인한 라벨 누수, 그리고 Stratus 문서·Sigma 룰·샘플 로그가 전부 공개돼 있다는 데서 오는 학습 데이터 오염이다. 그다음은 기저율(정상 비율)에 따라 FP 지표가 크게 달라지는 문제, temperature 0에서도 남는 비결정성, ATT&CK 버전 드리프트다.

### Cited Findings
- **라벨 누수: user-agent 표식**
  - [Docs] Stratus 기법 문서의 샘플 detonation 로그는 Grimoire로 수집·LogLicker로 익명화되며 `userAgent`가 `"stratus-red-team_c97089f1-..."`. — [Stratus 문서](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/)
  - [Vendor/1차] Grimoire는 공격 실행 시 UUID가 든 고유 user agent를 주입해 그 값으로 CloudTrail 로그를 찾음(LookupEvents API). Stratus 웹사이트에 AWS 기법별 detonation 로그가 공개돼 있음. — [Datadog Security Labs, Announcing Grimoire](https://securitylabs.datadoghq.com/articles/announcing-grimoire/); [GitHub DataDog/grimoire](https://github.com/dataDog/grimoire)
  - [PR] CMC 2026은 바로 이 표식으로 악성 라벨을 붙였다. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
- **라벨 누수: eventName = 기법**
  - [Docs] Stratus 문서의 Detection 절이 eventName을 직접 명시("CloudTrail's `StopLogging` event"). — [Stratus 문서](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/)
  - [Docs] SigmaHQ 룰도 eventSource + eventName(StopLogging/UpdateTrail/DeleteTrail) 단일 selection이며 falsepositives는 "Valid change in a Trail". — [SigmaHQ raw](https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml)
  - [Repo] LevaAverGit 저자도 "라벨이 룰이 매칭하는 바로 그 아티팩트에서 나오면 룰이 구조상 질 수 없다"고 경고. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
- **학습 데이터 오염**
  - [PR] ASE 2025: 데이터 오염이 LLM 취약점 탐지 성능을 유의하게 부풀림(스니펫만). — [Teamscale PDF](https://teamscale.com/hubfs/Publications/ASE_2025_vulnerability_detection.pdf)
  - [Preprint] CTIBench는 지식 컷오프 전/후 분할로만 오염을 점검했고 차이가 작았음(GPT-4 0.654 vs 0.621). — [arXiv HTML v3](https://arxiv.org/html/2406.07599v3)
  - [Preprint] ExCyTIn은 "새 벤치마크라 누수 가능성 낮다"고 주장만 하고 검정하지 않음. CTI-REALM은 리소스 그룹명·키볼트 ID·PII를 제거해 오염을 막는다고 기술하나, 공개 CTI 보고서·Sigma 룰의 학습 포함 여부는 논의 없음. — [ExCyTIn arXiv HTML](https://arxiv.org/html/2507.14201v1); [CTI-REALM arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
  - [PR] "Chasing Shadows: Pitfalls in LLM Security Research" (NDSS 2026, arXiv 2512.09549): 2023–2024년 보안·SE 동료심사 논문 72편 전부가 최소 1개 함정을 가졌고, 존재하는 함정 중 15.7%만 명시적으로 논의됨. 9개 함정(데이터 수집·사전학습·미세조정·프롬프트·평가 단계). — [arXiv abs](https://arxiv.org/abs/2512.09549). 9개 목록과 어떤 함정을 실험으로 보였는지는 원문 미확인(검색 요약은 데이터 누수가 포함된다고 함, 미검증).
- **파이프라인 의존성·비결정성**
  - (스니펫만) 사이버보안 벤치마크 8개 × 모델 10개 감사: 파이프라인 선택 하나로 점수가 80%p 넘게 바뀌고 순위가 뒤집힘. 서빙 설정 고정, judge 모델·프롬프트·디코딩 고정을 권고하고, 검토한 벤치마크들이 반복 생성 간 변동을 추정하지 않는다고 지적. — [arXiv 2609.08765](https://arxiv.org/html/2609.08765)
  - [Repo] temperature 0에서도 출력이 완전 결정적이지 않아 결과 캐시를 커밋. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
  - [Preprint] CTI-REALM은 상위 5개 모델을 3 epoch 반복, 표준편차 0.196–0.263(과제 난이도 분산인지 실행 간 분산인지 불명확). ExCyTIn·CMC·Poisoning the Watchtower는 temperature 0 단일 실행 또는 미보고. — [CTI-REALM](https://arxiv.org/html/2603.13517v2); [ExCyTIn](https://arxiv.org/html/2507.14201v1); [CMC](https://www.techscience.com/cmc/v87n2/66657/html)
- **기저율과 FP**
  - [Repo] 9.5% 사고 비율은 실제 SOC(<1%)보다 훨씬 높고 FP/1k는 유병률에 따라 달라진다. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
  - [Preprint] Alert-Bench는 원 분포(공격 약 18%)를 유지하고, 정상이 많은 데이터에서는 기각 위주 행동이 좋아 보이므로 공격 recall이 핵심이며 Investigation Load는 FNR과 함께 읽어야 한다고 명시. 교차 시나리오(wardbeck, 공격 5.93%)도 별도 보고. — [arXiv HTML](https://arxiv.org/html/2610.10608v1)
  - [PR] CMC 2026의 평가셋은 악성 61%(122/200)로 실제 CloudTrail보다 극단적으로 악성 비율이 높다. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
- **컨텍스트 창 한계**
  - [Preprint] CyberSOCEval: 샌드박스 보고서가 128k 토큰 한도에 근접. "필수 키"만 남기는 필터가 성능에 거의 영향이 없었지만, 시그니처 설명을 50자로 자르는 것이 정보를 잃을 수 있음. — [arXiv HTML](https://arxiv.org/html/2509.20166v1)
  - [Preprint] ExCyTIn: 원시 로그를 더 넣을수록 점수 하락(알림 전용 0.459 vs 원시 전용 0.213), 도구 출력 15행·10만 자 상한. — [arXiv HTML](https://arxiv.org/html/2507.14201v1)
  - [PR] CMC 2026은 이벤트 단위 분류만 했고 다중 이벤트 상관이 없다는 점을 한계로 인정. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
- **탐지 단위(이벤트/세션/사고)**
  - [Repo] LevaAverGit: 공격 버스트는 사고 1단위로 묶고 정상은 대개 이벤트 1건 = 1단위 → 단위 정의가 비대칭. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
  - [Preprint] Alert-Bench는 알림 단위이고 사고 단위 집계는 기술되지 않음. — [arXiv HTML](https://arxiv.org/html/2610.10608v1)
  - [Vendor 2차] SIABench는 트리아지 단위(최고 96%)와 전체 사고 단위(25건 중 8건)에서 결과가 크게 달랐다고 전해짐. — [Simbian 블로그](https://simbian.ai/blog/ai-soc-agent-alert-triage-evidence)
- **비용 측정 관행**
  - 이벤트당 $ + 지연(CMC: $0.00376, 4.1초) — [CMC](https://www.techscience.com/cmc/v87n2/66657/html); 알림당 토큰·도구 호출 수·지연·$(Alert-Bench: $0.016–0.109/alert) — [Alert-Bench](https://arxiv.org/html/2610.10608v1); 샘플당 총 토큰·단계 수(CTI-REALM, 달러 없음) — [CTI-REALM](https://arxiv.org/html/2603.13517v2); 백만 토큰당 단가 기준 효율(ExCyTIn) — [ExCyTIn](https://arxiv.org/html/2507.14201v1).

### Inferences
- **누수 차단(필수)**: LLM 두 arm의 입력에서 `userAgent`의 `stratus-red-team_*` 문자열을 정상 이벤트와 같은 분포의 user agent(예: 실제 aws-cli/boto3 문자열)로 바꿔야 한다. Stratus가 만드는 리소스 이름·역할 세션 이름에도 "stratus" 접두사가 남는지 실제 로그에서 grep으로 확인하고 똑같이 치환해야 한다(이번 조사에서 미확인). Sigma arm은 원래 eventName 기반이라 영향이 없지만, 공정성을 위해 세 arm에 같은 정제 로그를 넣는다.
- **eventName 누수 대응**: 공격과 같은 eventName을 가진 정상 이벤트(예: 정당한 UpdateTrail, PutBucketPolicy)를 정상셋에 의도적으로 넣어야 FP 측정이 의미를 가진다. 그렇지 않으면 세 arm 모두 "eventName 조회"만으로 만점에 가까워져 비교가 무의미해진다. eventName만으로 판별 가능한 기법과 맥락(파라미터·순서·주체)이 필요한 기법을 나눠 층별 보고하는 것도 방법이다.
- **오염 탐지 프로브**: (a) Stratus 웹사이트의 공개 샘플 로그, (b) 직접 Grimoire로 실행해 계정 ID·ARN·리소스명이 다른 로그를 따로 채점해 차이가 크면 암기 신호로 본다. CTIBench식 컷오프 전/후 분할은 Stratus 기법 추가 시점으로 흉내 낼 수 있다(추론).
- **기저율**: 정상:악성 비율을 2–3가지(예: 실제에 가까운 1% 내외와 10%)로 재표본해 정밀도·FP/1k를 함께 보고. 고정 데이터셋 하나만 쓰면 "FP율"이 데이터 구성에 따라 결정된다.
- **탐지 단위 사전 정의**: 이벤트 단위(각 CloudTrail 레코드)와 사고 단위(Stratus 실행 UUID 1개 = 사고 1건, 그 안의 이벤트 중 하나라도 맞으면 탐지)를 둘 다 보고. Sigma는 이벤트 단위가 자연스럽고 LLM 윈도우 방식은 사고 단위가 자연스러워 한 단위만 쓰면 한쪽에 유리해진다.
- **컨텍스트**: 이벤트 단건 / 주체(principal)·시간 윈도우 묶음 중 하나를 고정하고 윈도우 크기를 보고. ExCyTIn 결과를 보면 많이 넣을수록 좋아지지 않으므로, 필드 축약(필수 키만)을 기본으로 하되 그 영향을 작은 ablation으로 확인.
- **비결정성**: 각 LLM arm을 최소 3회(CTI-REALM 수준) 반복해 평균±표준편차 또는 부트스트랩 CI 보고, 모델 버전 문자열·temperature·top_p·시드·프롬프트 해시를 기록하고 원시 응답을 캐시·커밋.
- **비용**: arm별 입력/출력 토큰, 도구 호출 수, 지연, **$ per 1k events**(이벤트 단위)와 **$ per detected incident**를 모두 보고. Sigma arm은 계산 비용 ≈0이므로, 비교가 단순 금액이 아니라 "FP 1건 감소당 추가 비용" 같은 한계비용 형태가 되면 해석이 쉽다(추론).

### Gaps
- Stratus가 user agent 외에 리소스명 접두사 등 다른 식별 흔적을 남기는지 1차 확인 못 함.
- "Chasing Shadows"의 9개 함정 목록 원문 미확인.
- CloudTrail 규모(수십만 이벤트)에서 청킹 전략을 비교한 연구는 찾지 못함.
- 기저율 오류의 고전 문헌(Axelsson, "The Base-Rate Fallacy and the Difficulty of Intrusion Detection", ACM TISSEC 2000)은 이번 세션에서 열어 보지 않음. 인용하려면 원문 확인 필요.

## Q6. Sigma vs LLM vs LLM+도구를 CloudTrail에서 비교하는 공개·재현 가능한 벤치마크가 이미 있는가

### Takeaway
이번 검색 범위에서는 **없다.** 세 arm을 CloudTrail 공개 데이터로 비교하고 코드·데이터를 공개한 자료는 찾지 못했으므로 공백으로 보인다. 가장 가까운 것은 각각 한두 arm만 다룬다: CMC 2026(LLM vs LLM+RAG, Stratus, Sigma 없음, 데이터 요청 시 제공), LevaAverGit(Sigma vs 로컬 LLM, cloud_audit 포함, 도구 arm 없음, 소규모 비심사), CTI-REALM(Azure, 도구 ablation이 있지만 탐지가 아니라 룰 생성), FRM-Agent(CloudTrail 필터 생성, 벤더).

### Cited Findings
- CMC 2026: 기준선은 RAG 없는 Gemini뿐, Sigma·전통 ML·GuardDuty 비교는 향후 과제, 데이터는 요청 시 제공, 코드 공개 언급 없음. — [CMC HTML](https://www.techscience.com/cmc/v87n2/66657/html)
- LevaAverGit: Sigma vs LLM, 하이브리드 포함, 오프라인 재현 가능(Ollama)이나 도구 arm이 없고 CloudTrail 전용이 아님. — [GitHub](https://github.com/LevaAverGit/llm-log-anomaly-detection)
- CTI-REALM: search_sigma_rules·get_mitre_techniques 도구를 쓰는 에이전트 벤치마크지만 Azure 전용이고 AWS 일반화는 불명이라고 명시. — [arXiv HTML v2](https://arxiv.org/html/2603.13517v2)
- Stratus Red Team / Grimoire는 기법별 CloudTrail detonation 로그를 공개하고 탐지 룰 테스트용이라고 밝히지만, LLM 평가 하네스나 Sigma 대비 결과는 없음. — [Datadog Grimoire 발표](https://securitylabs.datadoghq.com/articles/announcing-grimoire/); [Stratus GitHub](https://github.com/DataDog/stratus-red-team)
- 그 밖에 검색된 Sigma 관련 LLM 연구는 대부분 LLM이 **Sigma 룰을 작성**하는 과제(SigmaForge, Sigma-Hunter, sigma-llm-bench)이지 탐지기로서 비교가 아님. — [Sigma-Hunter arXiv 2610.09007](https://arxiv.org/html/2610.09007); [SigmaForge (Springer)](https://link.springer.com/chapter/10.1007/978-3-032-23335-6_4); [sigma-llm-bench](https://github.com/Ayush-M99/sigma-llm-bench)

### Inferences
- "공개 Stratus CloudTrail + 정상 로그, Sigma / LLM / LLM+MCP 3-arm, 코드·프롬프트·원시 응답 공개"는 현재 공백으로 보이며, 가설이 틀려도 측정 자체가 기여라는 학생의 입장과 맞는다. 다만 "공백"은 아래 검색 범위 안에서의 판단이다.
- 재현성을 차별화 요소로 삼으려면 CMC 2026(데이터 비공개)과 대비되게 정제된 데이터셋·치환 스크립트·Sigma 룰 커밋 해시·ATT&CK 버전·모델 버전을 모두 공개하는 것이 핵심이다.

### Gaps
- **이번 세션의 공백 판정 근거 검색어**: "LLM CloudTrail threat detection evaluation", "LLM vs Sigma rules log detection comparison benchmark", "Stratus Red Team dataset LLM detection benchmark Sigma CloudTrail", "Datadog Security Labs LLM CloudTrail detection evaluation false positives", "CTI-REALM benchmark detection rule generation agent tools results", "MCP tool augmentation security tasks accuracy RAG vs plain LLM cybersecurity evaluation", "SOC agent benchmark 2026 LLM alert triage log investigation".
- **검색하지 못한 곳**: fwd:cloudsec, BSides, DEF CON Cloud Village 발표 목록; Elastic Security Labs·Google Cloud 보안 블로그; Invictus IR 등 다른 공개 CloudTrail 데이터셋; Google Scholar·Semantic Scholar 직접 검색. 여기에 유사 작업이 있을 수 있어 공백 판정의 확신도는 중간이다.
- 웹 검색 결과 요약은 검색 도구가 생성한 것이라, "(스니펫만)" 표시 항목은 원문 확인 전까지 인용 시 주의가 필요하다.
