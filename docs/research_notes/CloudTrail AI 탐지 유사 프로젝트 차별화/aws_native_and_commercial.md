# AWS 네이티브·상용 제품과의 중복 조사 (GuardDuty 중심)

> 조사 시점: 2026-11-01. 가격은 us-east-1 기준이며 확인 날짜는 2026-11-01이다.
> 표기 규칙: **[원문 확인]** = 페이지를 직접 열어 확인함. **[검색 요약]** = 검색 결과 요약만 보고 원문은 열지 않음(재확인 필요). **[로컬 확인]** = Stratus Red Team 저장소를 clone해서 grep으로 확인함(commit `92ff110`, 2026-10-29).

## Q1. GuardDuty Extended Threat Detection(ETD)과 attack sequence finding: 출시일, 상관분석 대상, 데이터 소스, ATT&CK 매핑, 기본 활성화 여부, 비용

### Takeaway
ETD는 2024-12-01에 GA됐다. GuardDuty를 켜면 **기본으로 켜지고 추가 비용이 없다**. 24시간 롤링 창 안의 "약한 신호(API 호출)"와 기존 finding을 묶어 Critical 등급 attack sequence finding 하나로 만들고, 자연어 요약·타임라인·MITRE ATT&CK 전술/기법 매핑·대응 권고를 함께 준다. 이 프로젝트의 "CloudTrail 입력 → 다단계 공격 흐름 설명"은 `AttackSequence:IAM/CompromisedCredentials`(데이터 소스: CloudTrail 관리 이벤트뿐)와 거의 정면으로 겹친다.

### Cited Findings
- **출시**: 2024-12-01 What's New에서 GA 발표. 여러 리소스·데이터 소스에 걸친 장기간 활동을 AI/ML로 상관분석해 attack sequence finding을 만든다고 설명 — [AWS What's New 2024-12](https://aws.amazon.com/about-aws/whats-new/2024/12/amazon-guardduty-extended-threat-detection/) [검색 요약]
- **finding 구성 요소**: Critical 등급, 자연어 요약, 이벤트 타임라인, ATT&CK 전술·기법 매핑, 처방형 대응 권고 — [AWS News Blog 출시 글](https://aws.amazon.com/blogs/aws/introducing-amazon-guardduty-extended-threat-detection-aiml-attack-sequence-identification-for-enhanced-cloud-security) [검색 요약]; FAQ에도 "MITRE ATT&CK® tactic and technique mappings"가 명시됨 — [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/) [원문 확인]
- **기본 활성화·무료**: "When you enable Amazon GuardDuty … Extended Threat Detection is also enabled by default. There is no additional cost" — [GuardDuty UG: ETD](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html) [원문 확인]; FAQ도 "automatically enabled for all new and existing GuardDuty customers at no additional cost"라고 적는다 — [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/) [원문 확인]
- **상관분석 방식**: API 활동과 GuardDuty finding을 "Signals"로 보고, 단독으로는 위협이 아닌 *weak signal*까지 포함해 순서가 맞으면 attack sequence를 만든다. 시간 창은 **24시간 롤링**. 보관(archived) 처리된 finding과 suppression rule로 자동 보관된 finding은 상관분석에서 제외된다 — [GuardDuty UG: ETD](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html) [원문 확인]
- **알고리즘 공개 수준**: 문서는 "proprietary correlation algorithms"를 쓰고 IP 평판, API 순서, 사용자 설정, 영향받는 리소스 같은 요인을 본다고만 적는다. 정확도나 오탐률 수치는 없다 — [GuardDuty UG: Attack sequence finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html) [원문 확인]
- **finding 유형 5종과 데이터 소스** — [GuardDuty UG: Attack sequence finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html) [원문 확인]
  - `AttackSequence:IAM/CompromisedCredentials`: **CloudTrail 관리 이벤트만** 사용. 같은 자격 증명이 여러 의심 행동을 하면 생성된다. AI Protection을 켜면 Bedrock/SageMaker finding(`Impact:IAMUser/AnomalousModelInvocation`, `CostHarvesting`, `PromptInjection.Direct`)도 신호로 들어간다.
  - `AttackSequence:S3/CompromisedData`: CloudTrail **S3 데이터 이벤트**와 관리 이벤트. 데이터 이벤트는 S3 Protection이 켜져야 들어간다.
  - `AttackSequence:EKS/CompromisedCluster`: EKS 감사 로그, Runtime Monitoring, 멀웨어 탐지, S3 데이터 이벤트, CloudTrail 관리 이벤트, VPC Flow Logs, DNS 로그.
  - `AttackSequence:ECS/CompromisedCluster`: Runtime Monitoring(Fargate/EC2)과 Malware Protection.
  - `AttackSequence:EC2/CompromisedInstanceGroup`: Runtime Monitoring, 멀웨어 탐지, VPC Flow Logs, DNS 로그. ASG, 인스턴스 프로파일, 런치 템플릿, CFN 스택, AMI, VPC ID를 기준으로 인스턴스를 묶는다.
- **기본(foundational) 플랜만으로 되는 시나리오**: "IAM privilege discovery activity on Amazon S3 APIs, and detect subsequent S3 control plane alterations, such as changes that make bucket resource policy more permissive." S3 Protection이 없으면 그 뒤의 데이터 유출 단계는 보지 못한다 — [GuardDuty UG: ETD](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html) [원문 확인]
- **확장 이력**: EKS로 확장한 AWS News Blog 글이 있고, 계정 조작·리소스 하이재킹·권한 상승 같은 ATT&CK 기법으로 매핑한다고 설명한다 — [AWS News Blog: ETD for EKS](https://aws.amazon.com/ru/blogs/aws/amazon-guardduty-expands-extended-threat-detection-coverage-to-amazon-eks-clusters/) [검색 요약, 날짜 미확인]. EC2·ECS 확장은 2025-12-02에 발표됐고 추가 비용 없이 자동 활성화된다 — [AWS What's New 2025-12](https://aws.amazon.com/about-aws/whats-new/2025/12/guardduty-extended-threat-detection-ec2-ecs/), [AWS News Blog](https://aws.amazon.com/blogs/aws/amazon-guardduty-adds-extended-threat-detection-for-amazon-ec2-and-amazon-ecs) [검색 요약]
- **출력 경로**: attack sequence finding도 일반 finding처럼 EventBridge로 자동 전송되고 S3로 내보낼 수 있다. 콘솔에서 샘플 finding을 만들 수 있다 — [GuardDuty UG: ETD](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html) [원문 확인]

### Inferences
- "CloudTrail만 보고 다단계 공격을 엮어 ATT&CK로 설명한다"는 기능은 이미 AWS가 **무료 기본 기능**으로 제공한다. 이 프로젝트가 기능 자체로 새롭다고 주장하기는 어렵다.
- 대신 ETD는 내부 로직과 정확도를 공개하지 않는다. 같은 Stratus 시나리오에서 ETD가 언제, 무엇을, 어떤 ATT&CK 기법으로 엮는지 **외부에서 측정한 자료**는 이번 조사에서 찾지 못했다. 이 공백이 프로젝트가 기여할 수 있는 지점이다.
- 공격 시퀀스는 24시간 창 안에서 같은 자격 증명이 여러 신호를 남겨야 생긴다. Stratus 기법을 하나씩 따로(detonate→cleanup) 실행하면 attack sequence가 생기지 않을 가능성이 높다. ETD와 비교하려면 여러 기법을 **같은 IAM 주체로 24시간 안에 연쇄 실행**하는 시나리오를 따로 설계해야 한다(추론, 미검증).

### Gaps
- ETD finding이 ATT&CK 기법을 **기법 ID 수준**(예: T1078.004)으로 주는지, 전술 이름만 주는지는 finding JSON 스키마를 열어 확인하지 못했다. 샘플 finding을 생성해 확인해야 한다.
- EKS 확장 정확한 날짜(2025년 6월로 기억하지만 원문 미확인).
- ETD의 정확도·오탐률을 AWS가 공개한 자료는 찾지 못했다.

## Q2. GuardDuty 기본 CloudTrail finding, 탐지 지연, 가격·무료 체험, Stratus Red Team과의 대응

### Takeaway
CloudTrail 관리 이벤트 기반 IAM finding은 크게 세 부류다. ML 이상 탐지(`*:IAMUser/AnomalousBehavior` 계열), 위협 인텔리전스·IP 평판(MaliciousIP, Tor, 유출 자격 증명), 규칙형(CloudTrail 로깅 비활성화, 비밀번호 정책 약화, 루트 사용, 펜테스트 OS)이다. 가격은 CloudTrail 관리 이벤트 100만 건당 $4.00이고 리전별 신규 계정 30일 무료다. 탐지 지연은 공식 수치가 없다("near real-time"). Stratus AWS 기법 46개 중 공식 문서에 GuardDuty finding을 탐지 수단으로 적은 것은 8개 남짓이다. "GuardDuty가 탐지하지 못한다"고 단정한 문서는 없지만, 우회·한계를 적은 기법이 3개 있다.

### Cited Findings
**가격 (확인일 2026-11-01, us-east-1)** — [GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/) [원문 확인]
- CloudTrail 관리 이벤트 분석: **100만 건당 $4.00**. 페이지 예시 기준이며 구간 할인 표시는 없다.
- VPC Flow Logs + DNS 로그 분석: 처음 500GB는 GB당 $1.00, 다음 2,000GB는 $0.50, 그 이후는 $0.25. 페이지 예시에서 읽은 값이라 세 번째 구간 경계는 다시 확인해야 한다.
- S3 Protection(CloudTrail S3 데이터 이벤트): 처음 5억 건은 100만 건당 $0.80, 다음 5억 건은 $0.40.
- EKS Protection(감사 로그): 처음 1억 건은 100만 건당 $1.60, 다음 1억 건은 $0.80.
- Runtime Monitoring: 처음 500 vCPU는 vCPU당 $1.50, 다음 4,500 vCPU는 $0.75.
- Lambda Protection과 AI Protection은 GB당 $1.00(처음 500GB, 예시 기준). RDS 로그인 활동은 vCPU·월당 $1.00. Malware Protection for S3는 GB당 $0.09에 객체 1,000개 평가당 $0.215.
- ETD 요금은 가격 페이지에 항목이 없다. 문서와 FAQ는 "no additional cost"라고 한다.
- **무료 체험**: 리전별 신규 계정 30일. 체험 중에는 "full feature set and detections"를 쓸 수 있다 — [GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/), [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/) [원문 확인]
- 가격 페이지에는 "subject to change"라는 문구와 © 2026 표기만 있고 갱신 날짜는 없다 — [GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/) [원문 확인]

**운영 특성**
- GuardDuty는 trail이 없어도 CloudTrail·VPC Flow·DNS의 **독립 데이터 스트림**을 직접 가져온다. 또 "does not look at historical data, only activity that starts after it is enabled"라고 명시한다 — [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/) [원문 확인]
- **탐지 지연**: FAQ는 "The timeframe to begin receiving findings depends on the activity level in your account"라고만 한다 — [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/) [원문 확인]. 새 finding ID는 EventBridge로 "near real-time" 전송된다. 같은 finding의 후속 발생은 기본 6시간 간격이고, 관리자 계정에서 15분이나 1시간으로 줄일 수 있다 — [GuardDuty UG: EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html) [검색 요약]. 2023년 Classmethod 글은 "5분 이내"라고 적었다(오래된 2차 자료) — [Classmethod (일본어)](https://dev.classmethod.jp/articles/tsnote-guardduty-eventbridge-finding-reaction-time/) [검색 요약]

**CloudTrail 관리 이벤트 기반 IAM finding 목록 (발췌)** — [GuardDuty UG: IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html) [원문 확인]
- **ML 이상 탐지 9종**: `CredentialAccess`(GetPasswordData, GetSecretValue, BatchGetSecretValue, GenerateDbAuthToken), `DefenseEvasion`(DeleteFlowLogs, StopLogging 등), `Discovery`(DescribeInstances, ListAccessKeys 등, 기본 Low), `Exfiltration`(PutBucketReplication, CreateSnapshot, RestoreDBInstanceFromDBSnapshot. 관리 이벤트 전용), `Impact`(DeleteSecurityGroup, UpdateUser, PutBucketPolicy), `InitialAccess`(StartSession, GetAuthorizationToken), `Persistence`(CreateAccessKey, ImportKeyPair, ModifyInstanceAttribute), `PrivilegeEscalation`(AssociateIamInstanceProfile, AddUserToGroup, PutUserPolicy). 모두 `:IAMUser/AnomalousBehavior` 형식이다. ML 모델은 요청한 사용자, 요청 위치, API 종류 같은 요인으로 "해당 user identity에게 비정상인가"를 판단한다.
- **규칙·인텔리전스형**: `Stealth:IAMUser/CloudTrailLoggingDisabled`(trail 삭제·갱신이나 로그 버킷 삭제 시, 기본 Low), `Stealth:IAMUser/PasswordPolicyChange`, `DefenseEvasion:IAMUser/BedrockLoggingDisabled`, `Policy:IAMUser/RootCredentialUsage`, `PenTest:IAMUser/KaliLinux|ParrotLinux|PentooLinux`, `Recon|UnauthorizedAccess:IAMUser/MaliciousIPCaller(.Custom)`, `TorIPCaller`, `CredentialAccess:IAMUser/CompromisedCredentials`(Amazon 위협 인텔리전스가 유출됐다고 판단한 키), `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B`, `InstanceCredentialExfiltration.InsideAWS/OutsideAWS`, `ResourceCredentialExfiltration.InsideAWS/OutsideAWS`(ECS 태스크·Lambda 자격 증명).
- **학습에 따른 억제**: InstanceCredentialExfiltration 계열은 "If GuardDuty observes continued activity from a remote host, its ML model will identify this as an expected behavior … will stop generating this finding"라고 적혀 있다. 같은 공격 IP로 반복 실험하면 두 번째부터는 finding이 나오지 않을 수 있다 — [GuardDuty UG: IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html) [원문 확인]

**Stratus Red Team 문서에 적힌 GuardDuty 탐지** [로컬 확인: `docs/attack-techniques/AWS/`, 기법 46개 중 "GuardDuty" 언급 파일 10개] — 저장소 [DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team), 공개 문서 [stratus-red-team.cloud](https://stratus-red-team.cloud/)
- `aws.credential-access.ec2-steal-instance-credentials` → `InstanceCredentialExfiltration.OutsideAWS`, `.InsideAWS`. 같은 페이지에 "Known detection bypasses" 링크([hackingthe.cloud](https://hackingthe.cloud/aws/avoiding-detection/steal-keys-undetected/))가 있다.
- `aws.defense-evasion.cloudtrail-stop`, `aws.defense-evasion.cloudtrail-delete` → `Stealth:IAMUser/CloudTrailLoggingDisabled`.
- `aws.defense-evasion.cloudtrail-event-selectors` → GuardDuty finding 대신 Rhino Security Labs의 **"cloudtrail_guardduty_bypass"** 연구를 참고로 단다. 이벤트 셀렉터를 바꿔 관리 이벤트 기록을 끄는 방식이 GuardDuty를 우회했다는 연구로 보이며 오래된 자료일 수 있다 — [Rhino 연구](https://github.com/RhinoSecurityLabs/Cloud-Security-Research/tree/master/AWS/cloudtrail_guardduty_bypass)
- `aws.exfiltration.s3-backdoor-bucket-policy` → `Policy:S3/BucketAnonymousAccessGranted`. 단 문서는 "if the S3 bucket was made public **(and not only shared with an attacker-controlled AWS account)**"라는 조건을 단다. Stratus 기법은 외부 계정에 공유하는 방식이므로, 이 전용 finding은 **나오지 않는 것으로 읽힌다**. 이번 조사에서 "탐지 안 됨"에 가장 가까운 문서 근거다.
- `aws.impact.s3-ransomware-batch-deletion`, `-individual-deletion`, `-client-side-encryption` → `Exfiltration:S3/AnomalousBehavior`, `Impact:S3/AnomalousBehavior.Delete`. 둘 다 S3 Protection(데이터 이벤트, 유료)이 필요하다.
- `aws.defense-evasion.organizations-leave`와 `aws.discovery.ec2-enumerate-from-instance`의 GuardDuty 언급은 탐지 수단이 아니다. 각각 조직 탈퇴 시 끊기는 통제와 열거 대상 API(`guardduty:ListDetectors`)를 가리킨다.
- 나머지 36개 기법(예: `iam-create-admin-user`, `iam-backdoor-role`, `lambda-backdoor-function`, `ec2-share-ebs-snapshot`, `rds-share-snapshot`, `secretsmanager-retrieve-secrets`, `bedrock-invoke-model`)의 문서는 CloudTrail 이벤트 기반 탐지만 설명하고 GuardDuty finding은 적지 않는다. 예를 들어 `iam-create-admin-user`는 "CreateUser, AttachUserPolicy, CreateAccessKey 이벤트 … impractical and prone to false positives"라고 적는다 [로컬 확인].
- Stratus는 공격 호출의 user agent에 `stratus-red-team_<UUID>` 형식의 상관 ID를 넣는다. 저장소의 GCP 기법 샘플 이벤트에서 `"callerSuppliedUserAgent": "stratus-red-team_4fbc5d44-…"`를 확인했다 — [stratus-red-team main.go (GCP 샘플)](https://github.com/DataDog/stratus-red-team/blob/main/v2/internal/attacktechniques/gcp/credential-access/secretmanager-retrieve-secrets/main.go) [로컬 확인. AWS 기법에도 같은 방식이 쓰이는지는 코드를 직접 확인하지 않음]
- 참고(오래된 자료): FalconForce는 Stratus로 시뮬레이션할 수 있는 AWS 공격 21개 중 19개를 Sentinel 규칙으로 탐지했다고 썼다. 대상은 GuardDuty가 아니라 Sentinel이며, Stratus 초기 버전 시점 글이다 — [FalconFriday 0xFF1C](https://medium.com/falconforce/falconfriday-detecting-realistic-aws-cloud-attacks-using-azure-sentinel-0xff1c-b62fd45c87dc) [검색 요약]

### Inferences
- 학생 샌드박스 계정의 CloudTrail 관리 이벤트는 월 수십만~수백만 건 규모일 것으로 보인다(추정). 그러면 GuardDuty 기본 요금은 월 몇 달러 수준이고, 30일 체험 안에 실험을 끝내면 사실상 무료다. "LLM이 GuardDuty보다 싸다"는 주장은 성립하기 어렵다. 비교한다면 **알림 1건당 설명·조사 비용**처럼 다른 축이 맞다.
- AnomalousBehavior 계열은 사용자별 기준선에 의존한다. 활동 이력이 거의 없는 새 계정에서는 Stratus 공격이 "정상"으로 학습되거나 반대로 모든 것이 이상으로 보일 수 있다. GuardDuty는 켠 뒤의 활동만 보므로 **공격 전에 정상 트래픽을 넣는 워밍업 기간**을 실험 설계에 넣어야 공정하다(추론).
- Stratus는 PenTest OS user agent를 쓰지 않는 것으로 보인다. 그렇다면 `PenTest:IAMUser/*`는 나오지 않을 것이고, 실험에서 Kali에서 실행할지 여부가 결과를 바꿀 수 있다(추론, 미검증).
- `stratus-red-team_<UUID>` user agent는 **정답 라벨(ground truth)**을 자동으로 붙이는 데 쓸 수 있다. 다만 LLM 입력에 그대로 두면 정답이 새므로 탐지 입력에서는 user agent를 지워야 한다(추론).
- 문서상 GuardDuty 전용 finding이 없는 기법(스냅샷·AMI 공유, Lambda 백도어, IAM 백도어 롤 등)은 AnomalousBehavior ML이 잡느냐에 달려 있다. Sigma/LLM이 GuardDuty와 **차이를 보일 가능성이 가장 큰 구간**이다(가설).

### Gaps
- API 호출부터 GuardDuty finding까지의 지연 시간은 AWS 공식 수치도 최근 독립 측정도 찾지 못했다. 실험에서 직접 재야 한다.
- Stratus 기법 전체에 대해 "GuardDuty가 실제로 탐지했다/못 했다"를 정리한 최근 독립 평가는 찾지 못했다. 서드파티 skill 페이지의 매핑은 출처 신뢰도가 낮아 제외했다.
- Rhino 우회 연구가 현재 GuardDuty에도 통하는지는 확인하지 못했다. 현재 문서의 CloudTrailLoggingDisabled 설명은 "deletion or update of a trail"이다.
- VPC/DNS 세 번째 요금 구간의 정확한 경계.

## Q3. 2026년 기준 다른 AWS 보안 AI 기능 (Security Hub, Security Incident Response, CloudTrail Lake NL 쿼리, AWS Security Agent, Detective)

### Takeaway
2025년 말~2026년에 AWS는 "탐지 → 상관분석 → 에이전트 조사" 경로를 네이티브로 채웠다. 새 Security Hub는 GuardDuty 위협을 취약점·설정 오류와 묶어 near real-time 노출 분석을 하고, Security Incident Response(SIR)는 CloudTrail·IAM·EC2·Cost Explorer를 뒤지는 조사 에이전트를 추가 비용 없이 붙였다. 반면 CloudTrail Lake(자연어 쿼리 생성 포함)는 2026-05-31부터 **신규 고객을 받지 않아** 학생 계정에서는 쓸 수 없다. AWS Security Agent는 앱 보안·펜테스트 도구라 CloudTrail 탐지와 직접 겹치지 않는다.

### Cited Findings
- **AWS Security Hub(신규)**: 2025-12-02 GA. near real-time 위험 분석, 추세, 통합 활성화·관리, 간소화된 가격을 내세우고 GuardDuty 위협 상관분석을 취약점·설정 오류 분석과 결합한다 — [AWS What's New 2025-12](https://aws.amazon.com/about-aws/whats-new/2025/12/security-hub-near-real-time-risk-analytics/), [AWS News Blog](https://aws.amazon.com/blogs/aws/aws-security-hub-now-generally-available-with-near-real-time-analytics-and-risk-prioritization/) [검색 요약]. re:Invent 2025 요약 글은 GuardDuty, Inspector, Security Hub CSPM, Macie 신호를 상관분석한다고 적는다 — [AWS Security Blog, 2025-12-08](https://aws.amazon.com/blogs/security/aws-launches-ai-enhanced-security-innovations-at-reinvent-2025/) [원문 확인]
- **Security Hub 가격**: 리소스 단위 과금(EC2 1, Lambda 1/12, ECR 이미지 1/18, IAM 사용자·롤 1/125 단위). 위협 분석은 GuardDuty 기반 별도 애드온이다 — [Security Hub Pricing](https://aws.amazon.com/security-hub/pricing) [검색 요약]. "$3.75/리소스 단위/월"은 서드파티 출처뿐이라 **미검증** — [fitgap](https://us.fitgap.com/products/019055/aws-security-hub)
- **AWS Security Incident Response 에이전트 조사**: 2025-11-21 발표. 케이스가 열리면 빠진 정보(지표, 리소스명, 시간 범위)를 찾고, **CloudTrail, IAM, EC2, Cost Explorer**에서 증거를 모아 상관분석한 뒤 요약을 제시한다. 기존 SIR 고객에게 추가 비용 없이 자동 활성화된다 — [AWS What's New 2025-11](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-security-incident-response-agentic-ai-powered-investigation), [AWS Security Blog](https://aws.amazon.com/blogs/security/accelerate-investigations-with-aws-security-incident-response-ai-powered-capabilities) [검색 요약]. SIR 서비스 자체는 2024-12-01 GA — [AWS What's New 2024-12](https://aws.amazon.com/about-aws/whats-new/2024/12/aws-security-incident-response/) [검색 요약]
- **AWS Security Agent**: re:Invent 2025 프리뷰. 개발 주기 전반의 보안 리뷰와 맥락 기반 온디맨드 펜테스트를 한다 — [AWS Security Blog, 2025-12-08](https://aws.amazon.com/blogs/security/aws-launches-ai-enhanced-security-innovations-at-reinvent-2025/) [원문 확인]. 온디맨드 펜테스트는 2026-03-31에 6개 리전에서 GA됐다 — [AWS What's New 2026-03](https://aws.amazon.com/about-aws/whats-new/2026/03/aws-security-agent-ondemand-penetration) [검색 요약]. FAQ 기준 요금은 **$50/task-hour**이고 신규 고객 체험이 있다 — [AWS Security Agent FAQ](https://aws.amazon.com/security-agent/faqs/) [검색 요약, 가격 원문 미확인]
- **CloudTrail Lake**: "no longer open to new customers starting on May 31, 2026". 기존 고객은 계속 쓸 수 있고, AWS는 CloudWatch로 이전하라고 권한다 — [CloudTrail UG: Lake availability change](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-service-availability-change.html) [검색 요약]. 자연어 쿼리 생성은 약 2.5년 전에 프리뷰로 나왔고 GA 여부는 확인하지 못했다 — [DevOpsChat(애그리게이터)](https://www.devopschat.co/articles/simplify-aws-cloudtrail-log-analysis-with-natural-language-query-generation) [검색 요약]
- **Amazon Detective**: 생성형 AI로 finding group을 자연어로 요약하고, IAM 대상 자동 조사(Investigations, API 제공)를 한다. 이미 있던 기능이다 — [AWS News Blog: Detective investigations & finding group summaries](https://aws.amazon.com/blogs/aws/amazon-detective-adds-investigations-and-finding-group-summaries-to-help-you-investigate-security-findings/), [Detective features](https://aws.amazon.com/detective/features/) [검색 요약]
- 같은 re:Invent 2025 발표에 오픈소스 MCP 서버인 IAM policy autopilot도 있다(IAM 정책 생성용이며 탐지와는 무관) — [AWS Security Blog, 2025-12-08](https://aws.amazon.com/blogs/security/aws-launches-ai-enhanced-security-innovations-at-reinvent-2025/) [원문 확인]

### Inferences
- "GuardDuty finding → 자연어 요약 → CloudTrail 조사"까지 AWS 안에서 이어진다(ETD 요약 + Detective 요약 + SIR 조사 에이전트). 이 프로젝트의 "공격 흐름 설명" 기능은 네이티브 제품과 겹치는 범위가 넓다.
- 다만 SIR은 별도 유료 서비스이고 Security Hub 위협 분석도 애드온이라, 학생 샌드박스에서 직접 비교할 수 있는 것은 사실상 GuardDuty(+ETD)와 Detective 정도다(요금 미확인).
- CloudTrail Lake가 신규 고객을 받지 않으므로 "CloudTrail에 자연어로 묻기"는 신규 계정에서 AWS 네이티브로 할 수 없다. CloudWatch Logs Insights의 자연어 쿼리 기능 여부는 확인하지 않았다.

### Gaps
- SIR 기본 요금 체계, Detective 요금, Security Hub 리소스 단가(공식 페이지 원문 미확인).
- SIR 조사 에이전트의 정확도나 평가 수치(검색에서 찾지 못함).
- CloudWatch(Logs Insights 등)에 CloudTrail용 자연어 쿼리나 AI 요약 기능이 있는지(미조사).
- Detective 생성형 AI 기능의 출시 날짜(2023년으로 기억하지만 원문 미확인).

## Q4. 상용 AI SOC·클라우드 탐지 제품: 클라우드 감사 로그 지원, ATT&CK 매핑, 공격 서사, 지표 공개 여부

### Takeaway
주요 벤더는 모두 "알림을 받아 LLM 에이전트가 증거를 모으고 Benign/Suspicious(또는 TP/FP) 판정과 근거를 낸다"는 기능을 출시했다(대부분 2025~2026년 GA). AWS CloudTrail은 거의 공통 지원 소스다. 공개된 정확도 수치는 **벤더 자체 보고**(Wiz 95%, Elastic 60→92%, Exaforce 오탐 80~90% 감소 등)뿐이다. **CloudTrail 한정 탐지율·오탐률·ATT&CK 매핑 정확도**를 공개한 제품은 찾지 못했다.

### Cited Findings
- **Datadog Bits AI Security Analyst**: Cloud SIEM 신호를 "end to end" 조사하는 자율 에이전트. 판정은 Benign/Suspicious이고 근거, 다음 단계, 규칙 튜닝 제안, 실행한 쿼리를 보여 준다. 활성화하면 Medium 이상 신호를 자동 조사한다. 지원 소스에 **AWS CloudTrail**과 GuardDuty(특정 finding 유형)가 들어 있다. 문서에는 정확도나 오탐 수치가 없다 — [Datadog Docs](https://docs.datadoghq.com/bits_ai/bits_ai_security_analyst) [원문 확인]. 2025년 6월 프리뷰 뒤 GA됐고, ATT&CK를 조사의 기반 프레임워크로 쓰며, 프리뷰 고객의 알림 "tens of thousands"를 조사했다고 밝혔다 — [Datadog Blog](https://datadoghq.com/blog/bits-ai-security-analyst/) [검색 요약]. 별도로 Observability Pipelines에 CloudTrail 로그에 ATT&CK 전술·기법을 태깅하는 "MITRE ATT&CK CloudTrail Enrichment" 팩이 있다 — [Datadog Docs: pack](https://docs.datadoghq.com/fr/observability_pipelines/packs/mitre_attack_cloudtrail_enrichment/) [검색 요약]. 참고로 Stratus Red Team도 Datadog이 관리한다 — [GitHub DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team)
- **Elastic Attack Discovery**: LLM이 알림을 분석해 관련 알림을 "attack narratives"로 묶는다. 각 discovery에는 제목·요약, 연관 알림 수와 **ATT&CK 매핑**, 관련 사용자·호스트, 추정 위협 행위자가 들어간다. 수동이나 일정으로 실행하고, LLM 커넥터(사용자 LLM 또는 Elastic Managed LLM)가 필요하다. Serverless와 Stack 모두 GA — [Elastic Docs](https://www.elastic.co/docs/solutions/security/ai/attack-discovery) [원문 확인. 지원 로그 소스와 정확도는 페이지에 없음]. Elastic Security Labs는 자사 SOC에서 AI 판정 정확도가 약 60%에서 92%로 올랐다고 보고했다. 모델을 바꾼 게 아니라 조사 가이드, 사용자 위험도, 같은 규칙의 30일 종결 사유 같은 맥락을 넣은 결과라고 한다(벤더 자체 보고) — [Elastic Security Labs](https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents) [검색 요약]
- **Exaforce**: 지식 그래프가 GuardDuty와 CloudTrail 등 AWS 텔레메트리를 수집해 identity → activity → alert를 연결한다. 2026-06에 AWS Security·AI Competency를 받았다 — [BusinessWire 2026-06-09](https://www.businesswire.com/news/home/20260609458725/en/Exaforce-Achieves-AWS-Security-Competency-and-AWS-AI-Competency-Validating-Its-Agentic-SOC-Across-the-Disciplines-That-Define-It) [검색 요약]. 오탐 감소 주장은 출처마다 80%([AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-loihrk4ijwvz4))와 90%([beri.net](https://www.beri.net/tools/exaforce))로 다르다. 후자는 "vendor-reported, not independently audited"라고 적는다 [검색 요약]
- **Wiz Blue Agent (Wiz Defend)**: Wiz Defend가 탐지한 위협을 자동 분류하고 런타임·클라우드 텔레메트리·identity 맥락으로 판정과 추론을 낸다. "triage capacity 4x", "95% automated investigation accuracy"는 벤더 주장이다. 텔레메트리를 ATT&CK에 매핑한다고 한다 — [Wiz Defend](https://www.wiz.io/platform/wiz-defend) [검색 요약]
- **Panther AI SOC Agent**: 데이터 레이크에서 주변 활동을 조회하고 알림을 낸 탐지 로직(detection-as-code)을 검토해 위험 분류를 낸다. CloudTrail 모니터링 연동과 ATT&CK 매핑 대시보드가 있다. 정확도 수치는 확인하지 못했다 — [Panther AI SOC Agent](https://panther.com/product/ai-soc-agent) [검색 요약]
- **Google SecOps Triage and Investigation Agent**: 2026년 1분기 GA. 알림에 TP/FP 판정과 단계별 설명을 보통 60~70초 안에 붙인다(Mandiant 모범 사례 기반) — [Google SecOps Q1 2026 Roundup](https://security.googlecloudcommunity.com/news-announcements-9/google-secops-q1-2026-feature-roundup-7381) [검색 요약]. 알림 500만 건 이상을 조사했다고 하지만 오탐률은 공개하지 않았다 — [TechInformed](https://techinformed.com/googles-soc-agent-cuts-alert-review-from-30-minutes-to-60-seconds/) [검색 요약]. 이전 공개 프리뷰 공지 — [Google Cloud Community](https://security.googlecloudcommunity.com/news-announcements-9/be-one-step-ahead-with-the-google-secops-alert-triage-and-investigation-agent-now-in-public-preview-6244)
- **Microsoft Security Copilot**: Microsoft 365 E5/E7에 포함됐다. 피싱 triage를 클라우드·identity 알림으로 넓힌 Security Alert Triage Agent는 2026년 4월 프리뷰다 — [Microsoft Tech Community](https://techcommunity.microsoft.com/blog/securitycopilotblog/from-alert-overload-to-decisive-action-how-security-copilot-agents-are-transform/4504213), [Microsoft Security Blog 2026-03-20](https://www.microsoft.com/en-us/security/blog/2026/03/20/secure-agentic-ai-end-to-end/) [검색 요약]. 공개된 정확도 수치는 피싱 triage 에이전트의 "판정 정확도 77% 향상"(통제 실험) 정도이고 클라우드 감사 로그 대상이 아니다 [검색 요약, 원 연구 미확인]
- **학술 벤치마크(참고)**: SIR-Bench는 CloudTrail 형태 데이터에서 사고 조사 에이전트를 평가해 TP 탐지 97.1%, FP 기각 73.4%를 보고했다 — [arXiv 2604.12040](https://arxiv.org/pdf/2604.12040) [검색 요약, 논문 본문 미확인]

### Inferences
- "LLM 판정 + 근거 + ATT&CK 매핑 + 공격 서사"는 2026년 기준 상용 SIEM/SOC의 **기본 기능**이 됐다. 데모 수준으로는 차별화되지 않는다.
- 벤더 수치는 정의(정확도? 자동 종결률?)도 데이터셋도 다르고 독립 검증이 없다. 공개 데이터와 공개 공격 시나리오로 **재현 가능한 측정**을 한 자료가 드물다.
- Datadog은 Stratus 제작사이면서 CloudTrail→ATT&CK 태깅 팩과 AI 분석가를 함께 판다. 이 프로젝트의 "Stratus + CloudTrail + ATT&CK" 조합은 한 벤더 안에서 이미 이어져 있다. 차별점은 기능이 아니라 공개성과 측정에서 찾아야 한다.

### Gaps
- 어떤 벤더도 CloudTrail 한정 탐지율·오탐률·ATT&CK 매핑 정확도를 공개하지 않았다(찾지 못함).
- Wiz, Panther, Google, Microsoft는 제품 페이지를 직접 열지 않았다. 가격(대부분 견적 기반)은 조사하지 않았다.
- Elastic Attack Discovery가 CloudTrail 기반 알림을 공식 지원 범위로 다루는지 문서에서 확인하지 못했다.
- SIR-Bench의 데이터셋 구성(실제 CloudTrail인지 합성인지)과 평가 방식은 원문을 열어 확인해야 한다(유사 학술 프로젝트 담당 조사와 겹칠 수 있음).

## Q5. 시사점: 이미 상품화된 것과 1인 학생 프로젝트가 아직 기여할 수 있는 곳

### Takeaway
"CloudTrail 기반 의심 행위 탐지", "다단계 공격 상관분석", "ATT&CK 매핑", "자연어 공격 서사", "LLM 에이전트 triage"는 모두 상품화됐다. GuardDuty에서는 무료이거나 100만 이벤트당 $4 수준이다. 1인 프로젝트는 AWS 규모의 위협 인텔리전스, 고객 전체 ML 기준선, 런타임 텔레메트리로는 경쟁할 수 없다. 남는 기회는 **블랙박스 제품들을 공개 시나리오로 투명하게 측정하는 것**, **설명 품질을 평가하는 것**, **알림당 비용과 지연을 공개하는 것**이다.

### Cited Findings
- 상품화 근거: ETD가 무료 기본 기능이고 ATT&CK 매핑과 자연어 요약을 제공함 — [GuardDuty UG: ETD](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-extended-threat-detection.html), [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/). CloudTrail 기반 ML 이상 탐지 9종 — [GuardDuty UG: IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html). SIR 조사 에이전트 — [AWS What's New 2025-11](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-security-incident-response-agentic-ai-powered-investigation). 상용 AI 분석가들 — [Datadog Docs](https://docs.datadoghq.com/bits_ai/bits_ai_security_analyst), [Elastic Docs](https://www.elastic.co/docs/solutions/security/ai/attack-discovery)
- 경쟁 불가 영역의 근거: GuardDuty는 Amazon 위협 인텔리전스로 유출 키를 판단하고(`CredentialAccess:IAMUser/CompromisedCredentials`), 독립 데이터 스트림을 직접 가져오며, "proprietary correlation algorithms"를 쓴다 — [GuardDuty UG: IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html), [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/), [GuardDuty UG: Attack sequence types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html)
- 측정 공백의 근거: ETD와 상용 제품 모두 CloudTrail 한정 정확도를 공개하지 않고, 벤더 수치는 "not independently audited"로 분류된다 — [beri.net](https://www.beri.net/tools/exaforce); GuardDuty 지연 시간 공식 수치가 없다 — [GuardDuty FAQ](https://aws.amazon.com/guardduty/faqs/)
- Stratus 문서 자체가 일부 기법에서 GuardDuty의 한계·우회를 적고 있다(s3-backdoor-bucket-policy의 공개 버킷 조건, ec2-steal-instance-credentials의 우회 링크, cloudtrail-event-selectors의 Rhino 우회 연구) — [Stratus Red Team](https://github.com/DataDog/stratus-red-team) [로컬 확인]

### Inferences
1. **차별화 1순위 — 공개·재현 가능한 비교 측정**: Stratus 46개 AWS 기법(또는 그 일부)에 대해 GuardDuty(+ETD), Sigma, LLM, LLM+MCP의 탐지 여부, 지연 시간, 오탐, ATT&CK 기법 일치도를 한 표로 공개한 자료는 이번 조사에서 찾지 못했다. 이것 자체가 학생 프로젝트의 핵심 산출물이 될 수 있다. 코드, 프롬프트, 라벨, 원시 결과를 모두 공개하는 것이 차별점이다.
2. **GuardDuty 커버리지 지도**: 문서상 GuardDuty 전용 finding이 없는 36개 기법에서 AnomalousBehavior ML이 실제로 반응하는지, 새 계정·워밍업 유무에 따라 달라지는지, 반복 실행 시 학습으로 억제되는지(InstanceCredentialExfiltration 문서의 학습 억제 문구)를 측정하면 실무에 쓸모 있는 결과가 된다.
3. **설명 품질 평가**: 상용 제품도 "서사"는 주지만 그 서사가 맞는지 측정하지 않는다. CloudTrail 이벤트 ID에 근거해 인용했는지, 단계 순서가 맞는지, ATT&CK 기법 ID가 정확한지, 환각이 없는지를 채점하는 루브릭이나 LLM-judge와 사람 검증을 설계하면 기여가 된다.
4. **비용·지연 투명화**: GuardDuty는 100만 이벤트당 $4이고 상용 AI SOC는 견적 기반이다. LLM 방식의 "알림 1건당 토큰 비용과 소요 시간", "이벤트 100만 건 처리 비용"을 공개 수치로 내면 GuardDuty와 다른 축에서 비교할 수 있다. 사전 필터(Sigma) 뒤에 LLM을 두는 하이브리드의 비용 효과도 측정 대상이다.
5. **MCP 그라운딩 효과 검증**: ATT&CK MCP는 기법 매핑 정확도에 직접 영향을 줄 수 있다. 반면 CVE MCP는 CloudTrail 제어 평면 공격(IAM, S3 정책, 스냅샷 공유)과 관련이 약해 효과가 작거나 오히려 잡음이 될 수 있다. 실험에서 "MCP 도구별 기여"를 분리해 측정하는 것을 권한다(추론).
6. **실험 설계 주의**: GuardDuty는 켠 뒤의 활동만 보고, 기준선 학습과 반복 억제가 있으며, ETD는 24시간 안의 연쇄 행위가 필요하다. 그러니 (a) GuardDuty를 먼저 켜고 워밍업하고, (b) 단일 기법과 연쇄 시나리오를 나누고, (c) 공격 출발 IP와 주체를 통제하고, (d) Stratus user agent는 라벨링에만 쓰고 탐지 입력에서는 지워야 한다.
7. **주장 수위**: "GuardDuty보다 잘 탐지한다"는 이길 가능성이 낮고 반박도 쉽다. "GuardDuty가 공개하지 않는 것을 측정했다", "설명 가능성과 비용을 정량화했다"는 방어 가능한 주장이다.

### Gaps
- 1인 학생 수준에서 "GuardDuty vs LLM on Stratus"를 이미 공개한 블로그나 논문이 있는지는 이 조사 범위(AWS·상용 제품)에서 확인하지 않았다. 유사 오픈소스·학술 프로젝트 담당 조사와 교차 확인이 필요하다.
- 상용 AI SOC 제품의 실제 가격은 대부분 견적 기반이라 비교 가능한 공개 단가를 찾지 못했다.
