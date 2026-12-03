# 보안 프로젝트 아이디어 탐색과 추천

작성일: 2026-10-29

이 문서는 아이디어 설계와 조사 결과다. 랩을 배포하거나 공격·방어 코드를 실행해 검증한 결과는 아니다.

정정: 이 문서의 기존 1~3위 추천은 철회한다. 세 후보 모두 AWS API·EventBridge·Lambda 또는 일반 에이전트 도구로 같은 핵심 데모를 만들 수 있다. 아래 2~5절은 당시의 평가 기록이며 현재 추천이 아니다. 현재 결론은 6절에 있다.

## 1. 사전 조사

### 이미 있는 프로젝트

- AWS의 [awslabs/mcp](https://github.com/awslabs/mcp)에는 범용 AWS API, CloudTrail, 보안 평가용 MCP Server가 있다.
- [Prowler](https://github.com/prowler-cloud/prowler)는 MCP Server와 Attack Paths를 제공한다.
- AWS의 [Automated Security Response on AWS](https://github.com/aws-solutions/automated-security-response-on-aws)는 Security Hub finding에 대한 playbook을 실행하고, 선택적으로 MCP 연결도 지원한다.

따라서 조회·스캔·공격 경로 설명만 하는 프로젝트는 차별점이 약하다. 이 문서의 추천안은 격리된 랩에서 공격과 대응을 맞붙이고, 대응 뒤 공격자의 재시도가 실패하는지 확인하는 데 집중한다. 이는 설계 판단이다.

### 실습 도구의 현재 상태

다음 날짜와 라이선스는 2026-10-29에 공개 저장소 메타데이터를 확인한 값이다. 최근 갱신만으로 시나리오가 정상 동작한다고 보증할 수는 없다.

| 도구 | 확인 결과 | 프로젝트에서의 용도 |
|---|---|---|
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | 2026-10-14 갱신, BSD-3-Clause. Windows 직접 지원 없음 | 정답이 있는 AWS 실습 환경 |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | 2026-10-28 갱신, Apache-2.0 | 작은 단위의 클라우드 공격 재현 |
| [Pacu](https://github.com/RhinoSecurityLabs/pacu) | 2026-05-19 갱신, BSD-3-Clause | 참고용 AWS 공격 프레임워크. 초기 범위에는 과함 |
| [Prowler](https://github.com/prowler-cloud/prowler) | 2026-10-28 갱신, Apache-2.0 | 자세 진단과 기존 제품 비교 |
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite) | 보관 처리되지 않음, GPL-2.0. 확인된 마지막 갱신 2025-09-23 | 새 핵심 의존성으로 쓰기 전 호환성 확인 필요 |

### 실제 사례와 AWS 동작

Halcyon이 2025년에 조사한 Codefinger 사례에서는 탈취한 AWS 키로 S3 SSE-C와 Lifecycle을 악용해 데이터에 접근하지 못하게 만들고 삭제 시한을 걸었다. MITRE ATT&CK은 Lifecycle 기반 삭제를 T1485.001로 분류한다. 다만 2026년 현재 새 S3 버킷에서는 SSE-C가 기본으로 비활성화된다. 추천안은 옛 사건을 그대로 재현하지 않고 Lifecycle 변경과 자격증명 차단에 초점을 둔다.

출처: [Halcyon 원 조사](https://www.halcyon.ai/jp/blog/abusing-aws-native-services-ransomware-encrypting-s3-buckets-with-sse-c), [MITRE T1485.001](https://attack.mitre.org/techniques/T1485/001/), [AWS S3 현재 설정](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

비교용 웹 후보의 계기가 된 PHP2Shell에 대해서는 PHP가 2026년 10월 21일 관련 보안 업데이트를 발표했다. 아래 웹 아이디어는 실물 exploit을 재현하거나 배포하는 계획이 아니다. 출처: [PHP 공식 발표](https://www.php.net/archive/2026.php/)

### 실시간 대응의 한계

- CloudTrail 로그 파일의 S3 전달은 API 호출 뒤 평균 약 5분이며 보장 시간은 아니다. [AWS 문서](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html)
- 일반적인 CloudTrail trail과 Event history는 management event를 다룬다. S3 GetObject·DeleteObject 같은 object-level data event는 별도 활성화가 필요하다. [management event 문서](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html), [S3 data event 문서](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html)
- CloudTrail을 경유한 EventBridge 규칙은 대응을 깨우지만, 원래 API 호출을 동기적으로 막지는 못한다. S3의 직접 EventBridge 이벤트는 Object Created·Object Deleted 등을 제공하며 PutBucketLifecycle 변경의 대체 신호는 아니다. [S3 직접 이벤트](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-s3.html)
- GuardDuty의 새 finding은 생성된 뒤 EventBridge에 근실시간으로 전달된다. finding이 생성되기까지의 시간은 별개다. [GuardDuty 문서](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)

따라서 방어안은 이미 끝난 피해를 되돌린다고 주장하지 않는다. 미래에 예약된 피해와 공격자의 후속 행동을 막는지 측정한다.

## 2. 후보 18개와 당시 MCP 검사

T1은 에이전트가 도구 결과에 따라 다음 호출을 선택하는지, T2는 최소 3개 도구의 결과가 연결되는지, T3은 자료를 채팅에 붙여 넣는 것만으로 같은 데모가 성립하지 않는지 확인한다. T4는 신뢰할 수 없는 도구 출력을 처리하는지 보는 가산 항목이다. 이 검사는 MCP 프로토콜 자체의 필수성을 입증하지 못했다. 표의 통과는 당시의 약한 검사에만 해당한다.

통과와 탈락은 설계안에 대한 판단이다. 탈락 후보는 추천 대상이 아니다. 모든 후보는 본인 소유의 분리 AWS 계정 또는 로컬 랩만 대상으로 한다.

| ID | 한 줄 아이디어 | 누가 무엇을 막거나 바꾸나 | MCP 판정 |
|---|---|---|---|
| C1 클라우드·퍼플·정상 기능 | 탈취한 실습 키로 S3 Lifecycle 위험 규칙을 만들고 블루가 규칙과 키를 격리 | 소유자가 예약된 삭제와 같은 키의 재설정을 막음 | T1 통과, T2 계정 확인→현재 규칙→키 상태→복구, T3 실제 변경, T4 설계, 통과 |
| C2 클라우드·퍼플·정상 기능 | 레드가 실습 IAM 키로 권한을 넓히고 블루가 자격증명을 무효화 | 소유자가 탈취 키의 후속 호출을 끊음 | T1 통과, T2 이벤트→키 소유자→권한→무효화, T3 실제 변경, T4 설계, 통과 |
| C3 클라우드·퍼플·정상 기능 | 레드가 실습 S3 버킷의 공개 범위를 넓히고 블루가 맞는 차단을 선택 | 소유자가 새 익명 접근을 막음 | T1 통과, T2 BPA→bucket policy→복구→익명 조회, T3 실제 변경, T4 설계, 통과 |
| C4 클라우드·레드·버그 | CloudGoat ec2_ssrf에서 SSRF 단서부터 Lambda 목표까지 탐색 | 랩 소유자가 앱·IAM 경계를 수정 | T1 통과, T2 Lambda 단서→앱 검사→S3 단서→목표 호출, T3 살아 있는 상태와 행동, T4 설계, 통과 |
| C5 클라우드·레드·버그 | CloudGoat vulnerable_lambda의 함수 입력 취약점과 IAM 상승을 탐색 | 랩 소유자가 함수 입력 검증과 역할 권한을 수정 | T1 통과, T2 역할→함수 설정→실습 호출→목표, T3 실제 호출, T4 설계, 통과 |
| C6 클라우드·블루·정상 기능 | Security Group 변경 뒤 현재 노출을 확인하고 위험 ingress만 닫음 | 랩 운영자가 새 네트워크 노출을 닫음 | T1 통과, T2 이벤트→현재 규칙→허용 목록→철회, T3 실제 변경, T4 설계, 통과 |
| C7 클라우드·블루·정상 기능 | Lambda Function URL 공개 이벤트마다 URL을 일괄 제거 | 랩 운영자가 공개 URL을 닫음 | T1 실패, T2 통과, T3 통과, T4 미흡. 분기 없이 같은 제거를 하므로 탈락 |
| C8 클라우드·레드·정상 기능 | 실습 IAM PassRole과 Lambda 권한을 연결해 flag에 도달 | 소유자가 역할 전달 범위를 줄임 | T1 통과, T2 권한→전달 역할→실습 실행→flag, T3 실제 행동, T4 설계, 통과 |
| C9 클라우드·레드·정상 기능 | EKS ServiceAccount 권한을 고정 순서로 훑어 flag를 읽음 | 운영자가 과한 권한을 줄임 | T1 실패, T2 통과, T3 통과, T4 미흡. 에이전트 판단이 없어서 탈락 |
| C10 클라우드·퍼플·버그 | 취약한 ECS 웹앱의 무해한 RCE 표식 뒤 해당 task만 격리 | 운영자가 task의 후속 접근을 막음 | T1 통과, T2 앱 결과→task 상태→격리→재검사, T3 실제 격리, T4 설계, 통과 |
| C11 클라우드·블루·정상 기능 | CloudTrail 이벤트를 설명한 뒤 매번 같은 IAM kill switch 실행 | 운영자가 한 키를 끊음 | T1 실패, T2 통과, T3 통과, T4 미흡. 고정 대응이라 탈락 |
| C12 클라우드·블루·정상 기능 | Prowler finding마다 지정된 remediation만 자동 실행 | 운영자가 해당 설정을 되돌림 | T1 실패, T2 통과, T3 통과, T4 미흡. 고정 매핑이라 탈락 |
| N13 로컬 웹·블루·버그 | PHP2Shell을 복제하지 않는 무해한 RCE 랩에서 서비스별 격리 선택 | 운영자가 컨테이너의 후속 요청을 끊음 | T1 통과, T2 서비스 상태→요청 표식→격리→재검사, T3 실제 격리, T4 설계, 통과 |
| N14 로컬 MCP·퍼플·버그 | 레드가 도구 응답에 악성 지시를 넣고 블루가 실습 토큰을 폐기 | MCP 운영자가 도구 응답을 통한 권한 오남용을 막음 | T1 통과, T2 응답 검사→권한 확인→토큰 폐기→재시도, T3 실제 폐기, T4 설계, 통과 |
| N15 로컬 웹·퍼플·버그 | XSS 표식이 보이면 언제나 같은 경로를 차단 | 운영자가 그 경로를 닫음 | T1 실패, T2 통과, T3 통과, T4 미흡. 고정 차단이라 탈락 |
| N16 로컬 웹·레드·버그 | SQL injection에 미리 정한 무해한 입력 하나만 전송 | 소유자가 그 입력을 막도록 앱을 수정 | T1·T2 실패, T3 통과, T4 미흡. 분기와 도구 연결이 없어 탈락 |
| N17 로컬 웹·블루·버그 | 취약 응답을 받으면 항상 같은 HTTP 설정을 덮어씀 | 운영자가 그 설정을 바꿈 | T1 실패, T2 통과, T3 통과, T4 미흡. 고정 패치라 탈락 |
| N18 로컬 웹·레드·버그 | 허용된 SQL injection 랩에서 응답별 검증 경로로 flag 탐색 | 소유자가 실제 통과한 입력 경로를 수정 | T1 통과, T2 범위→응답→다음 검사→flag, T3 살아 있는 호출, T4 설계, 통과 |

C4와 C5의 시나리오는 [CloudGoat 목록](https://github.com/RhinoSecurityLabs/cloudgoat)에 있다. 18개는 클라우드 12개와 비클라우드 6개, 레드·블루·퍼플 각 6개, 버그·정상 기능 각 9개다.

## 3. 당시 후보 평가: 순위 철회

평가 점수는 확인된 사실이 아니라 설계상 판단이다. 각 항목은 1~5점. 총점은 아하×2 + 친구 시연×2 + 클라우드 적합도 + 실용 결론 + 혼자 검증 가능성으로 계산한다. 만점은 35점이다. 같은 총점이면 아하 점수를 우선했다.

| 순위 | 후보 | 아하 | 시연 | 클라우드 | 실용 | 검증 | 총점 |
|---|---|---|---|---|---|---|---|
| 1 | C1 Lifecycle 방어 대결 | 5: 보관 기능이 협박으로 연결 | 5: 위험 규칙과 복구가 보임 | 5: S3·IAM | 5: 내 키와 권한 점검 | 4: 재시도로 판별, 삭제 실험 금지 | 34 |
| 2 | C2 탈취 키 차단 대결 | 5: 정상 키가 공격 경로가 됨 | 5: 성공 호출이 거부됨 | 5: IAM | 4: 키 축소·교체 | 3: STS 세션 별도 판정 | 32 |
| 3 | C4 CloudGoat SSRF 경로 | 5: SSRF→IMDS→S3→Lambda | 4: 랩 사전 설치 필요 | 5: AWS | 4: 앱·역할 경계 수정 | 4: Lambda 목표가 명확 | 31 |
| 4 | C3 S3 공개 범위 대결 | 4: 정책 조합이 드러남 | 4: 이벤트 지연 가능 | 5: S3 | 5: 익명 접근 차단 | 5: 익명 요청으로 판별 | 31 |
| 5 | C6 Security Group 복구 | 3: 경로가 짧음 | 4: 포트 닫힘이 보임 | 5: EC2 | 5: 노출 축소 | 5: 연결 재검사 | 29 |
| 6 | C8 PassRole 경로 | 5: 역할 전달이 권한 상승으로 연결 | 3: 설명 단계가 많음 | 5: IAM·Lambda | 4: 전달 범위 축소 | 3: 자원·비용 확인 필요 | 28 |
| 7 | N14 MCP 응답 오염 | 4: 데이터가 지시로 바뀜 | 5: 짧은 대결 가능 | 1: 클라우드와 거리 있음 | 4: 토큰·도구 권한 변경 | 5: 금지 호출 여부 확인 | 28 |
| 8 | C10 ECS task 격리 | 5: 웹 취약점이 task 권한으로 연결 | 3: 설정 복잡 | 5: ECS | 4: task 격리 | 2: 경계가 많음 | 27 |
| 9 | N13 로컬 RCE 격리 | 5: 앱 취약점과 격리 연결 | 4: 로컬에서 빠름 | 1: 클라우드 아님 | 4: 서비스 격리 | 4: 접속 전후 비교 | 27 |
| 10 | C5 Lambda 취약 함수 | 4: 입력과 IAM 연결 | 3: 랩 설치 필요 | 5: AWS | 3: 해당 함수에 국한 | 3: 경로별 확인 필요 | 25 |
| 11 | N18 로컬 SQLi 탐색 | 4: 응답별 경로 변경 | 4: 짧게 시연 가능 | 1: 클라우드 아님 | 3: 앱 입력 수정 | 4: flag 판별 | 24 |

## 4. 당시 상위 3개 상세 설계: 참고용

### C1. S3 Lifecycle 방어 대결

한 줄 피치: 탈취한 실습 키로 만든 삭제 예약을 블루 에이전트가 현재 S3 상태를 확인해 제거하고, 그 키의 재설정 권한까지 끊는다.

친구 시연: 미리 준비한 로컬 시간 가속 랩에서 레드가 버킷 상태를 확인하고 위험한 Lifecycle 규칙을 건다. 화면에 삭제 예약이 나타난다. 블루가 기존 정상 규칙과 새 위험 규칙을 구분해 위험 규칙만 제거한다. 마지막으로 레드의 동일한 재설정 시도가 거부된다. 이것이 5분 시연의 핵심 장면이다. AWS EventBridge의 실제 소요 시간은 별도 화면에 측정값으로 표시하며, 5분 안에 도착한다고 가정하지 않는다.

아하와 매리트: 보관 관리용 Lifecycle과 IAM 키가 연결되면 삭제 협박 경로가 된다. 계정 소유자는 PutBucketLifecycleConfiguration 권한을 줄이고, 이미 걸린 위험 규칙과 그 규칙을 다시 걸 수 있는 키를 함께 처리할 수 있다. 데모의 성공 판정은 위험 설정 제거와 재시도 거부다. 이미 삭제된 데이터 복구를 주장하지 않는다. S3 Lifecycle 동작은 versioning 상태에 따라 다르고 실행도 비동기다. 출처: [S3 Lifecycle 동작](https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html), [Lifecycle 지연](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html)

실시간 대응: AWS 랩에서는 PutBucketLifecycleConfiguration의 CloudTrail event name인 PutBucketLifecycle을 EventBridge가 받아 실행기를 깨운다. 블루가 현재 규칙·versioning·보호 설정·호출 주체를 다시 조회한다. 허용된 실습 버킷의 위험 규칙을 제거하고, 실습 IAM 키를 비활성화한다. API 호출부터 이벤트 도착, 에이전트 시작, 수정, 재검증까지 각각 계측한다. 응답 시간은 보장하지 않는다. 이미 끝난 직접 삭제나 대량 재암호화를 이 설계가 막는다고 주장할 수 없다. 출처: [S3 CloudTrail 이벤트 이름](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)

자체 MCP 도구:

| 이름 | 입력 → 출력 | 감싸는 API |
|---|---|---|
| verify_lab_scope | run_id → 허용 account·버킷·주체 | STS GetCallerIdentity, 랩 manifest |
| read_lifecycle | bucket → 현재 규칙·상태 hash | S3 GetBucketLifecycleConfiguration |
| read_protection | bucket → versioning·Object Lock 상태 | S3 조회 API |
| inspect_event_principal | event_id → 키 소유자·유형 | CloudTrail 이벤트, IAM 조회 |
| propose_containment | 상태 hash·event → 규칙별 처리안 | 자체 정책 엔진, diff |
| remove_lab_rule | bucket·규칙 ID·상태 hash → 변경 결과 | S3 PutBucketLifecycleConfiguration |
| disable_lab_key | 실습 키 ID → 비활성화 결과 | IAM UpdateAccessKey |
| verify_containment | 버킷·키 → 재조회·레드 재시도 결과 | S3·IAM 제한 조회 |

에이전트 루프: 레드가 현재 버킷 보호 상태와 자기 권한을 보고 가능한 실습 동작을 고른다. 블루는 이벤트를 단서로 현재 상태를 다시 읽고, 정상 규칙을 보존할 수 있는지 판단한다. 확인한 상태 hash가 달라졌다면 다시 조사한다. 위험 규칙 제거 뒤 키 유형에 맞는 대응을 고르고, 레드에게 재시도를 시킨다. 기존 규칙을 안전하게 보존할 수 없거나 주체가 IAM role session이면 자동 변경을 멈춘다. S3 설정 변경에 원자적 compare-and-swap을 가정하지 않으므로 재조회만으로 경합을 완전히 막는다고 주장하지 않는다.

MCP 필수성: T1은 버킷 보호 상태와 키 종류별로 다음 도구와 행동이 달라서 통과한다. T2는 버킷 확인→현재 규칙→주체 확인→복구→재검증으로 통과한다. T3은 초기 로그를 대화창에 넣어도 지금의 규칙을 다시 조회하거나, 규칙과 키를 변경하거나, 레드 재시도를 판별할 수 없어서 통과한다. 다른 프로그래밍 인터페이스도 AWS API를 호출할 수 있다는 점은 인정한다. 이 프로젝트에서는 자체 MCP Server가 레드·블루의 유일하게 허용된 도구 경로와 권한 경계가 되도록 한다.

실습과 안전: 분리된 AWS 계정과 실습 전용 버킷·키를 쓴다. 기본은 로컬 시뮬레이션이다. 실제 AWS 쓰기는 account ID, resource tag, 실행별 확인 토큰이 모두 일치할 때만 허용한다. AWS에서는 빈 버킷 또는 먼 만료일의 더미 버킷에서 설정 변경만 시험한다. 실제 객체 삭제는 시험하지 않는다. AWS Budgets는 비용 알람으로 쓰되 실시간 지출 상한으로 취급하지 않는다. 출처: [AWS Budgets 갱신 주기](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-best-practices.html)

단계와 검증:

1. 로컬 대결: 위험 규칙 설정→제거→재시도 실패. 정상 규칙 보존까지 상태 비교.
2. AWS 읽기 전용: 실습 버킷 설정을 MCP로 조회하고 Console·AWS CLI 읽기 결과와 비교.
3. 제한된 AWS 대응: 실습 규칙 복구와 실습 키 비활성화. API 재조회와 같은 키의 호출 실패 확인.
4. 이벤트 연결: 실제 EventBridge가 실행기를 깨우는지 확인. 각 구간을 20회 계측하고 누락·지연도 기록.

예상 난관과 차별점: EventBridge 지연과 설정 변경 경합이 핵심 난관이다. 일반적인 finding 조회나 고정 playbook과 달리 Lifecycle 협박의 시간차, 현재 상태별 대응, 레드의 재시도 결과에 범위를 고정한다.

### C2. 탈취 키의 후속 행동 차단

한 줄 피치: 실습용 AWS 키가 공격 경로에 쓰이면 블루가 실제 소유자와 파생 권한을 확인하고 해당 자격증명을 끊는다.

친구 시연: 레드가 격리된 IAM 사용자 키로 더미 S3 객체를 읽는다. 의심 행동 이벤트 뒤 블루가 원래 키, 새 키, role session 중 무엇인지 구별한다. 허용된 실습 키를 비활성화하고 같은 S3 호출이 거부되는지 본다. sts:GetCallerIdentity의 실패 여부는 판정으로 쓰지 않는다. AWS 문서상 명시적 deny가 있어도 이 신원 조회는 반환될 수 있다. 출처: [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

아하와 매리트: 정상 액세스 키가 S3·IAM API를 잇는 공격 권한이 될 수 있다는 점이 드러난다. 계정 소유자는 장기 키의 필요성, 권한, 사용처를 확인하고 후속 호출을 끊을 수 있다. 출처: [AWS 액세스 키 업데이트](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html)

실시간 대응: CloudTrail 경유 EventBridge의 실습용 CreateAccessKey나 허용된 고위험 IAM 변경 이벤트가 실행기를 깨운다. 블루는 이벤트의 accessKeyId만 믿지 않고 키 소유자와 현재 권한을 다시 확인한다. 고정 응답 시간은 약속하지 않고 구간별로 계측한다. 이미 끝난 데이터 읽기·복사는 되돌릴 수 없다. IAM 사용자 키 비활성화가 이미 발급된 모든 STS 세션을 없앤다고도 주장하지 않는다. role session 무효화는 별도 경로이며 정상 사용자에게 영향을 줄 수 있다. 출처: [CloudTrail 신원 필드](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html), [role session 무효화 범위](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)

자체 MCP 도구:

| 이름 | 입력 → 출력 | 감싸는 API |
|---|---|---|
| verify_lab_scope | run_id → 허용 account·사용자 | STS, 랩 manifest |
| resolve_key_owner | 이벤트·키 ID → IAM 사용자 또는 세션 유형 | CloudTrail, IAM ListAccessKeys |
| inspect_effective_path | 사용자·대상 → 정책과 허용 여부 | IAM 조회, SimulatePrincipalPolicy |
| read_key_activity | 키 ID → 마지막 사용·현재 상태 | IAM GetAccessKeyLastUsed |
| disable_lab_user_key | 허용된 키 ID → 비활성화 결과 | IAM UpdateAccessKey |
| test_lab_access | 키 handle·더미 객체 → 허용/거부 | 제한된 S3 GetObject |

에이전트 루프: 이벤트→키 소유자→권한과 현재 사용→IAM 사용자 키와 임시 세션 분기→허용된 키만 비활성화→같은 리소스 재시도. IAM policy simulator는 사전 판단에만 쓰고 최종 증거는 실제 허용된 API 호출로 받는다. simulator 결과는 실제 환경과 다를 수 있다. 출처: [IAM policy simulator 한계](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)

MCP 필수성: T1은 키 종류와 소유자에 따라 대응이 달라서 통과한다. T2는 이벤트→키→권한→차단→재시도로 통과한다. T3은 붙여 넣은 로그로 현재 키 상태를 확인하거나 무효화하거나 재시도를 판정할 수 없어서 통과한다. MCP Server는 원시 키 대신 내부 key_handle을 모델에 반환한다.

실습과 안전: 평소 사용하는 키는 대상에서 제외한다. 실습 전용 IAM 사용자와 더미 객체만 쓴다. 블루의 UpdateAccessKey 권한도 해당 사용자로 제한한다. 레드·블루 자격증명은 분리하고 secret access key는 채팅이나 로그에 남기지 않는다. 비용 알람과 리소스 allowlist를 쓴다.

단계와 검증:

1. 로컬 키 상태 랩: 성공→비활성화→거부의 전후 응답 비교.
2. AWS 실습 사용자: 실제 실습 키 사용. 다른 사용자 키는 유지되는지 확인.
3. EventBridge 연결: 이벤트, 차단 시각, 재시도 결과 기록.
4. 세션 분기: STS 사례에서 IAM 사용자 키 자동 조치가 실행되지 않는지 확인.

예상 난관과 차별점: 키 하나를 끄는 행동 자체는 새롭지 않다. 어떤 자격증명을 끊을지 구별하고, 끊긴 뒤 같은 권한 경로가 실제로 닫혔는지 보여주는 것이 프로젝트의 가치다.

### C4. CloudGoat SSRF 경로 탐색 레드 에이전트

한 줄 피치: 에이전트가 CloudGoat ec2_ssrf 랩의 현재 단서를 따라 SSRF, EC2 metadata, S3, Lambda의 연결을 찾고 flag 목표를 수행한다.

친구 시연: 랩을 미리 설치한다. 레드 에이전트가 읽을 수 있는 Lambda 설정의 단서를 본 뒤 웹앱 또는 다른 리소스 중 다음 조사를 고른다. 허용된 웹앱 SSRF 테스트에서 얻은 권한 handle로 사설 S3 단서를 확인하고 마지막으로 목표 Lambda를 호출한다. 처음의 제한된 사용자 권한으로는 불가능했던 목표 호출이 여러 경계를 지나 성공하는 순간이 핵심이다. 이 경로와 목표는 CloudGoat의 실제 시나리오에 기반한다. 출처: [CloudGoat ec2_ssrf](https://github.com/RhinoSecurityLabs/cloudgoat/blob/master/cloudgoat/scenarios/aws/ec2_ssrf/README.md)

아하와 매리트: 웹앱의 SSRF, EC2 instance profile, S3에 저장된 자격증명, Lambda 권한이 연결된다. 랩 소유자는 앱의 요청 경계와 역할의 권한 중 무엇을 줄여야 이 경로가 끊기는지 확인한다. 취약점은 실습 웹앱의 SSRF이며 AWS 자체의 버그가 아니다.

자체 MCP 도구:

| 이름 | 입력 → 출력 | 감싸는 도구·API |
|---|---|---|
| get_lab_manifest | run_id → 허용 리소스 ID·목표 | CloudGoat 생성 결과 |
| inspect_lab_lambda | Lambda ID → 허용된 설정 단서 | AWS Lambda 조회 |
| probe_lab_app | 등록된 probe ID → 앱 응답·handle | 실습 웹앱에만 고정된 HTTP 검사 |
| inspect_lab_role | handle → 역할 이름·허용 작업 | EC2·IAM 조회, 원시 키 비노출 |
| list_lab_bucket | handle·등록된 버킷 → 객체 메타데이터 | S3 ListObjectsV2 |
| read_lab_clue | 등록된 객체 handle → 다음 단서 handle | 제한된 S3 조회 |
| invoke_goal_lambda | 목표 handle → 성공 여부·flag 판정 | Lambda Invoke |

에이전트 루프: 시작 권한으로 가능한 조회를 고른다. Lambda 단서가 EC2 웹앱을 가리키면 등록된 SSRF probe를 선택한다. 결과의 권한 handle로 현재 허용 작업을 확인하고 S3 단서가 목표와 연결되는지 본다. 목표 Lambda를 호출한다. 단서가 다르거나 거부되면 이전 결과를 근거로 다른 허용 경로를 선택한다. 서버가 정답 순서를 강제로 실행하지 않는다.

MCP 필수성: T1은 응답에 따라 다음 리소스와 probe가 달라서 통과한다. T2는 Lambda→웹앱→역할→S3→목표 호출로 통과한다. T3은 walkthrough를 채팅에 붙여도 현재 배포된 리소스 ID·권한·앱 응답을 확인하거나 목표 Lambda를 호출할 수 없어서 통과한다.

실습과 안전: CloudGoat 전용 AWS 계정을 쓰고 MCP 도구는 run_id에 등록된 호스트·버킷·Lambda만 받는다. 임의 URL, 임의 명령, 원시 자격증명 출력은 제공하지 않는다. 서버 내부의 짧은 수명 handle로 권한을 전달한다. 배포 전 예상 자원·비용을 확인하고 비용 알람을 건다. CloudGoat는 Windows 직접 지원을 안내하지 않으므로 이 사용자 환경에는 WSL/Linux 구성이 필요하다. 출처: [CloudGoat README](https://github.com/RhinoSecurityLabs/cloudgoat)

단계와 검증:

1. 로컬 축소 랩: 정답·오답 경로가 구별되고 flag 판정이 되는지 확인.
2. CloudGoat 읽기: 랩의 현재 단서가 시나리오 문서의 목표와 일치하는지 확인.
3. 제한된 레드 행동: 목표 Lambda 호출 기록과 flag 판정 확인.
4. 경계 수정: SSRF 또는 IAM 권한을 줄인 뒤 이전 경로가 그 지점에서 실패하는지 확인.

예상 난관과 차별점: 클라우드 자원 설치·비용과 원시 자격증명 노출 방지가 어렵다. 범용 공격 프레임워크 대신 한 CloudGoat run에만 묶인 MCP 도구와 명확한 성공 판정을 만든다. 레드 중심이라 C1·C2보다 진행 중 차단 피드백과의 적합도는 낮다.

## 5. 당시 추천: 철회

C1은 당시 추천안이었다. 현재는 MCP Server를 제거해도 EventBridge→Lambda→AWS SDK로 핵심 방어와 재시도 검증이 가능하므로 추천하지 않는다.

당시 제시한 로컬 랩→AWS 읽기→제한된 변경→EventBridge 단계는 AWS 대응 실험의 순서로는 여전히 쓸 수 있다. 다만 MCP Server를 직접 구축해야 하는 이 프로젝트의 최종 설계로는 부족하다.

세 상위안 모두 CloudTrail·HTTP 응답·파일의 텍스트를 신뢰할 수 없는 데이터로 취급한다. MCP Server는 구조화된 필드만 돌려주고, 리소스 allowlist와 실제 IAM 권한으로 행동을 제한한다. 모델이 도구 출력의 지시 문장을 실행 권한으로 승격하지 않도록 한다. Claude Code에 동일한 AWS 자격증명으로 범용 shell 접근을 허용하면 MCP 제한을 우회할 수 있으므로 실습 자격증명은 제한된 서버 프로세스에만 둔다. 출처: [MCP 도구 명세](https://modelcontextprotocol.io/specification/2025-11-25/server/tools), [AWS 에이전트 접근 보안](https://aws.amazon.com/blogs/security/secure-ai-agent-access-patterns-to-aws-resources-using-model-context-protocol/)

## 6. MCP 필수성 재평가

### 판정 기준 수정

기존 T3은 로그를 채팅에 붙여 넣는 방식만 대안으로 비교했다. 하지만 MCP가 없어도 에이전트는 AWS SDK·CLI나 일반 함수 호출을 사용할 수 있다. 따라서 추가 질문이 필요하다.

T0: MCP Server와 MCP 도구 호출을 완전히 제거하고 일반 AWS API 호출로 바꿔도 프로젝트의 핵심 데모와 보안 질문이 그대로 남는가? 그렇다면 MCP 필수성 실패다.

| 기존 상위 후보 | MCP 없이 가능한 구현 | 새 판정 |
|---|---|---|
| C1 S3 Lifecycle 방어 | EventBridge→Lambda→S3·IAM API | T0 실패. MCP는 포장층 |
| C2 탈취 키 차단 | GuardDuty/EventBridge→Lambda→IAM API | T0 실패. MCP는 포장층 |
| C4 CloudGoat SSRF 탐색 | 일반 에이전트의 AWS SDK·HTTP 도구 | T0 실패. 동적 에이전트는 가능하지만 MCP 프로토콜은 필요 없음 |

이 세 후보가 무가치하다는 뜻은 아니다. 다만 고정 조건인 MCP Server 중심 보안 프로젝트로 추천할 근거가 없다. 특히 T1과 T2는 에이전트의 동적 도구 사용을 확인할 뿐, MCP의 필수성을 증명하지 않는다.

### 다시 탐색할 방향

새 후보는 공격이나 방어 대상 자체가 MCP의 도구·응답·권한 경계여야 한다. 아래는 재탐색의 출발점이며, 조사와 실습 검증을 끝낸 새 순위는 아니다.

1. AWS MCP 도구 호출 관문. 레드 에이전트가 실습용 악성 MCP 도구 응답을 따라 S3 Lifecycle 변경을 시도한다. 직접 만든 블루 MCP 관문은 tools/call 직전에 현재 AWS 상태와 호출 범위를 확인해 위험 호출을 거부하고 해당 실습 세션의 도구 권한을 축소한다. 막을 대상은 AWS 설정 변경 자체보다 MCP를 통해 제안된 위험한 도구 호출이다.
2. MCP 도구 응답 오염 대결. 레드가 실습 MCP Server의 도구 결과에 지시문을 숨겨 블루에게 실습용 IAM 권한 변경을 유도한다. 블루 에이전트는 출처와 실제 AWS 상태를 조회한 뒤 오염된 upstream 서버를 격리하고 토큰을 폐기한다. 결과로 운영자가 오염된 도구의 후속 호출을 막는다.
3. MCP 도구 목록·schema 변조 감시. 레드가 허용된 랩 upstream 서버의 도구 설명 또는 입력 schema를 바꿔 더 넓은 AWS 동작을 유도한다. 블루가 tools/list 변경을 확인하고 권한 확장 여부에 따라 그 upstream의 도구 호출을 중단한다. 결과로 운영자가 승인되지 않은 도구 권한 변경을 막는다.

세 방향은 MCP의 tools/list, tools/call, 도구 응답과 신뢰 경계가 실험 대상이다. MCP Server를 제거하면 실험 대상인 MCP 도구 호출과 변조가 사라진다. 안전 판정은 모델의 말이 아니라 서버의 결정적 정책과 실제 거부 결과로 확인해야 한다. 다만 첫 방향도 단순한 AWS API 프록시로 구현하면 다시 T0에서 탈락한다. 구현 전에 MCP 메시지와 도구 권한 경계가 실제 관문을 통과하는지 설계를 검증해야 한다.

근거: [MCP 도구 명세](https://modelcontextprotocol.io/specification/2025-11-25/server/tools), [AWS의 MCP 접근 경계 설명](https://aws.amazon.com/blogs/security/secure-ai-agent-access-patterns-to-aws-resources-using-model-context-protocol/).
