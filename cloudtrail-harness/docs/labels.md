# 라벨과 정답 (Task 7)

작성 2026-11-02. 아래 숫자는 `python -m cth.labels` 실행 결과에서 생성했다. 코드는 `src/cth/labels.py`, `src/cth/attack.py`다.

## 요약

- 정답표: Stratus 기법 36개, 전술이 없는 기법 0개
- 기법 정답 수준: 하위기법 포함 13개, 상위 기법만 4개, 매핑 없음 19개. 계획(D1)의 예상 13 / 4 / 19와 같다
- ATT&CK 버전 대응표: 147개 항목 (v18.1 기준으로 바꿀 수 있는 다른 버전·폐기 ID)
- v18.1 유효 기법 835개 중 폐기 제외 유효 691개, v19.2 유효 697개

## 정답표 (Stratus 기법 → v18.1)

전술은 Stratus `mitreAttackTactics`를 v18.1 TA ID로 바꾼 것이다. 기법은 Stratus가 `frameworkmappings`(AWS Threat Technique Catalog)에 적은 ID만 쓰고, MITRE에 없는 `.A###` 접미사는 상위 기법으로 접었다.

| Stratus 기법 | 전술 | 정답 기법 (수준) | 비고 |
|---|---|---|---|
| `aws.credential-access.ec2-get-password-data` | TA0006 | - | 전술: mitreAttackTactics [Credential Access]. 기법: frameworkmappings 없음 |
| `aws.credential-access.ec2-steal-instance-credentials` | TA0006 | T1552.005 (sub) | 전술: mitreAttackTactics [Credential Access]. 기법: T1552.005 (Threat Technique Catalog for AWS) |
| `aws.credential-access.secretsmanager-batch-retrieve-secrets` | TA0006 | - | 전술: mitreAttackTactics [Credential Access]. 기법: frameworkmappings 없음 |
| `aws.credential-access.secretsmanager-retrieve-secrets` | TA0006 | - | 전술: mitreAttackTactics [Credential Access]. 기법: frameworkmappings 없음 |
| `aws.credential-access.ssm-retrieve-securestring-parameters` | TA0006 | - | 전술: mitreAttackTactics [Credential Access]. 기법: frameworkmappings 없음 |
| `aws.defense-evasion.cloudtrail-delete` | TA0005 | T1562.008 (sub) | 전술: mitreAttackTactics [Defense Evasion]. 기법: T1562.008 (Threat Technique Catalog for AWS) |
| `aws.defense-evasion.cloudtrail-event-selectors` | TA0005 | T1562.008 (sub) | 전술: mitreAttackTactics [Defense Evasion]. 기법: T1562.008 (Threat Technique Catalog for AWS) |
| `aws.defense-evasion.cloudtrail-stop` | TA0005 | T1562.008 (sub) | 전술: mitreAttackTactics [Defense Evasion]. 기법: T1562.008 (Threat Technique Catalog for AWS) |
| `aws.defense-evasion.dns-delete-logs` | TA0005 | - | 전술: mitreAttackTactics [Defense Evasion]. 기법: frameworkmappings 없음 |
| `aws.defense-evasion.organizations-leave` | TA0005 | T1666 (parent) | 전술: mitreAttackTactics [Defense Evasion]. 기법: T1666.A002 → T1666 (.A### 접미사를 상위 기법으로 접음; Threat Technique Cata |
| `aws.defense-evasion.vpc-remove-flow-logs` | TA0005 | - | 전술: mitreAttackTactics [Defense Evasion]. 기법: frameworkmappings 없음 |
| `aws.discovery.ec2-download-user-data` | TA0007 | - | 전술: mitreAttackTactics [Discovery]. 기법: frameworkmappings 없음 |
| `aws.execution.ec2-launch-unusual-instances` | TA0002 | T1496 (parent), T1578.002 (sub) | 전술: mitreAttackTactics [Execution]. 기법: T1496.A008 → T1496 (.A### 접미사를 상위 기법으로 접음; Threat Technique Catalog fo |
| `aws.execution.ec2-user-data` | TA0002, TA0004 | - | 전술: mitreAttackTactics [Execution, Privilege Escalation]. 기법: frameworkmappings 없음 |
| `aws.execution.ssm-send-command` | TA0002 | - | 전술: mitreAttackTactics [Execution]. 기법: frameworkmappings 없음 |
| `aws.execution.ssm-start-session` | TA0002 | - | 전술: mitreAttackTactics [Execution]. 기법: frameworkmappings 없음 |
| `aws.exfiltration.ec2-security-group-open-port-22-ingress` | TA0010 | T1562.007 (sub) | 전술: mitreAttackTactics [Exfiltration]. 기법: T1562.007 (Threat Technique Catalog for AWS) |
| `aws.exfiltration.ec2-share-ami` | TA0010 | - | 전술: mitreAttackTactics [Exfiltration]. 기법: frameworkmappings 없음 |
| `aws.exfiltration.ec2-share-ebs-snapshot` | TA0010 | T1578.001 (sub) | 전술: mitreAttackTactics [Exfiltration]. 기법: T1578.001 (Threat Technique Catalog for AWS) |
| `aws.exfiltration.ec2-share-ebs-volume` | TA0010 | T1578 (parent) | 전술: mitreAttackTactics [Exfiltration]. 기법: T1578 (Threat Technique Catalog for AWS) |
| `aws.exfiltration.rds-share-snapshot` | TA0010 | T1496 (parent) | 전술: mitreAttackTactics [Exfiltration]. 기법: T1496.A007 → T1496 (.A### 접미사를 상위 기법으로 접음; Threat Technique Catalog |
| `aws.impact.bedrock-invoke-model` | TA0040 | - | 전술: mitreAttackTactics [Impact]. 기법: frameworkmappings 없음 |
| `aws.initial-access.console-login-without-mfa` | TA0001 | T1078 (parent) | 전술: mitreAttackTactics [Initial Access]. 기법: T1078.A001 → T1078 (.A### 접미사를 상위 기법으로 접음; Threat Technique Catal |
| `aws.lateral-movement.ec2-instance-connect` | TA0008 | - | 전술: mitreAttackTactics [Lateral Movement]. 기법: frameworkmappings 없음 |
| `aws.lateral-movement.ec2-serial-console-send-ssh-public-key` | TA0008 | - | 전술: mitreAttackTactics [Lateral Movement]. 기법: frameworkmappings 없음 |
| `aws.persistence.iam-backdoor-role` | TA0003 | T1098.003 (sub) | 전술: mitreAttackTactics [Persistence]. 기법: T1098.003 (Threat Technique Catalog for AWS) |
| `aws.persistence.iam-backdoor-user` | TA0003, TA0004 | T1098.001 (sub) | 전술: mitreAttackTactics [Persistence, Privilege Escalation]. 기법: T1098.001 (Threat Technique Catalog for AWS) |
| `aws.persistence.iam-create-admin-user` | TA0003, TA0004 | T1136.003 (sub) | 전술: mitreAttackTactics [Persistence, Privilege Escalation]. 기법: T1136.003 (Threat Technique Catalog for AWS) |
| `aws.persistence.iam-create-backdoor-role` | TA0003 | T1098.003 (sub) | 전술: mitreAttackTactics [Persistence]. 기법: T1098.003 (Threat Technique Catalog for AWS) |
| `aws.persistence.iam-create-user-login-profile` | TA0003, TA0004 | T1098.001 (sub) | 전술: mitreAttackTactics [Persistence, Privilege Escalation]. 기법: T1098.001 (Threat Technique Catalog for AWS) |
| `aws.persistence.lambda-backdoor-function` | TA0003 | - | 전술: mitreAttackTactics [Persistence]. 기법: frameworkmappings 없음 |
| `aws.persistence.lambda-layer-extension` | TA0003, TA0004 | - | 전술: mitreAttackTactics [Persistence, Privilege Escalation]. 기법: frameworkmappings 없음 |
| `aws.persistence.lambda-overwrite-code` | TA0003 | - | 전술: mitreAttackTactics [Persistence]. 기법: frameworkmappings 없음 |
| `aws.persistence.rolesanywhere-create-trust-anchor` | TA0003, TA0004 | - | 전술: mitreAttackTactics [Persistence, Privilege Escalation]. 기법: frameworkmappings 없음 |
| `aws.persistence.sts-federation-token` | TA0003 | T1098.001 (sub) | 전술: mitreAttackTactics [Persistence]. 기법: T1098.001 (Threat Technique Catalog for AWS) |
| `aws.privilege-escalation.iam-update-user-login-profile` | TA0004 | - | 전술: mitreAttackTactics [Privilege Escalation]. 기법: frameworkmappings 없음 |

접은 ID는 `evidence` 열에 원본 ID가 남아 있다. 정답에서 뺀 ID는 0개다.

## ATT&CK 버전 대응표

규칙별 건수: `v18-revoked-chain` 132개, `revoked-by` 15개

대응표는 STIX 번들의 `revoked-by` 관계로 만들었다. MITRE가 공식 기계 판독 대응표를 내는지는 확인하지 못했다. attack-stix-data 저장소 전체 트리에서 이름에 crosswalk, changelog, mapping, diff가 들어간 파일은 `CHANGELOG.md` 하나뿐이었고 받지 않았다. 그래서 변경 근거는 STIX 파일 자체(폐기 객체와 그것이 가리키는 대체 객체)다.

### 규칙 `v18-revoked-chain` 표본 5개

| 입력 ID | 입력 이름 | v18.1 ID | v18.1 이름 |
|---|---|---|---|
| T1077 | (v18.1에서 폐기 또는 없음) | T1021.002 | SMB/Windows Admin Shares |
| T1161 | (v18.1에서 폐기 또는 없음) | T1546.006 | LC_LOAD_DYLIB Addition |
| T1168 | (v18.1에서 폐기 또는 없음) | T1053 | Scheduled Task/Job |
| T1180 | (v18.1에서 폐기 또는 없음) | T1546.002 | Screensaver |
| T1206 | (v18.1에서 폐기 또는 없음) | T1548.003 | Sudo and Sudo Caching |

### 규칙 `revoked-by` 표본 5개

| 입력 ID | 입력 이름 | v18.1 ID | v18.1 이름 |
|---|---|---|---|
| T1685.002 | Disable or Modify Cloud Log | T1562.008 | Disable or Modify Cloud Logs |
| T1685.004 | Disable or Modify Linux Audit System Log | T1562.012 | Disable or Modify Linux Audit System |
| T1686 | Disable or Modify System Firewall | T1562.004 | Disable or Modify System Firewall |
| T1686.001 | Cloud Firewall | T1562.007 | Disable or Modify Cloud Firewall |
| T1686.002 | Network Device Firewall | T1562.013 | Disable or Modify Network Device Firewall |

확인 예: v19의 `T1685.002`는 {"v18_ids": ["T1562.008"], "rule": "revoked-by"}로 바뀌고, `T1562.008`은 v18.1에서 그대로 유효하다. (SigmaHQ의 v19 태그를 채점할 때 쓴다)

## Invictus 보조 셋 라벨 (본 실험과 분할에 넣지 않는다)

| 라벨 | 건수 |
|---|---|
| attack | 214 |
| preparation | 1006 |
| overlap | 932 |
| background | 579 |
| background-unverified | 169 |
| 합계 | 2900 |

라벨은 `userAgent` 패턴으로 정했다. `stratus-red-team`만 있으면 attack, Terraform만 있으면 preparation, 서비스 호출이면 background, 나머지는 background-unverified다.

### overlap 932건 처리

두 패턴이 함께 있는 이벤트가 932건이다. 계획은 이것을 손으로 확인한다고 했지만 사람이 볼 양이 아니라서 데이터로 판단했다.

- 이 이벤트들의 user agent는 모두 `... terraform-provider-aws/... stratus-red-team_<uuid> HashiCorp-terraform-exec/...` 모양이다. Terraform provider 문자열 사이에 Stratus UUID가 끼어 있다. Stratus가 warmup 때 Terraform을 실행하면서 자기 UA 접미사를 넘긴 것이다.
- 이벤트 이름이 `PutParameter`, `CreateSecret`, `DescribeRouteTables`, `DescribeNatGateways` 같은 인프라 구성 호출 위주다.
- 대조: 순수 Stratus UA를 가진 attack 이벤트(214건)는 75%(161건)가 Stratus 기법 로그에 나오는 eventName이지만, overlap은 12%(932건 중 109건)뿐이다.
- **결정:** overlap은 preparation으로 처리하고 채점에서 가린다. 근거는 위 세 가지이고, 이 판단은 사람이 이벤트를 하나씩 확인한 것이 아니다.
- 사람 확인은 시드 고정 표본 40행으로 줄였다: `answers/invictus-overlap-sample.csv` (시드 `20261102:invictus-overlap-sample:v1`). 이 표본을 보고 preparation이 아닌 것이 보이면 알려 달라. 이 보조 셋은 본 실험을 막지 않는다.
