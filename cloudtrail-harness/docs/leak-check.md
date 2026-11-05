# 누수 검사 결과 (단위 수준)

- 실행: `python -m cth.leakcheck --stage units --permutations 500` (2026-11-04 04:55 UTC)
- 단위: Stratus 36개(기법 단위, 공격, 거르지 않음), Panther 본 풀 84개(이벤트 하나씩, 정상), Elastic 본 풀 88개(파일 단위, 정상). 이벤트는 각각 311, 84, 94건.
- 정상은 본 풀 이벤트만 관문에 넣는다(원본 값으로 판정, `cth.pool`: 콘솔 로그인, AWS 서비스 호출, 서비스·브라우저 UA, 액세스 키 없는 이벤트는 보조 풀). 관문에 넣지 않은 보조 풀 이벤트: Panther 143건, Elastic 42건(본 풀은 84건, 94건).
- 통일한 eventVersion: `1.08` (입력 전체에서 가장 흔한 값)
- 분류기 특징에서 eventTime의 형식·값·존재 여부를 뺐다. 케이스를 만들 때 eventTime이 전부 새 시각으로 덮어쓰이므로, 출처별 시각 서식 차이는 가짜 단서가 되기 때문이다.
- 관문 측정: 특징 dict를 DictVectorizer로 벡터화한 로지스틱 회귀(class_weight=balanced)를 이벤트 행으로 학습하고 단위 묶음 5겹 교차검증(GroupKFold, 셔플)으로 예측한다. 단위마다 이벤트 예측의 다수결로 하나의 예측을 내고(동률은 예측 확률 평균으로 가름) 단위 기준 균형 정확도를 잰다. 교차검증 시드 0~4의 평균이 관측값이다. 무작위 분포는 비교에 든 단위의 출처 라벨을 단위 단위로 섞어(공격 단위 수 유지) 같은 방식으로 500회 잰 값이다. p값 = (무작위 점수 ≥ 관측값인 횟수 + 1) / (500 + 1). p ≥ 0.05면 통과(우연과 구분되지 않음), 양성 대조(치환 전 전체 비교)는 p < 0.01이어야 한다.
- 참고용 분류기(아래 "참고", "기존 0.55 기준" 열): 같은 모델의 이벤트 단위 균형 정확도와 단위 재표본 1,000회 부트스트랩의 95% 구간. 계수의 양수는 알파벳순 두 번째 라벨(`benign`) 쪽이다.

## 문자열 검사

| 항목 | 치환 전 | 치환 후 |
|---|---|---|
| "stratus"(대소문자 무관)가 든 이벤트 수 | 315 | 0 |
| 가짜 리전 문자열(36종)이 든 이벤트 수 | 312 | 0 |
| `awsRegion`이 regions.json에 없는 이벤트 수 | 312 | 0 |
| 금지 낱말(22개, 낱말 단위·대소문자 무관)이 문자열 값에 든 이벤트 수 | 179 | 0 |
| "go-sdk"(대소문자 무관)가 든 이벤트 수 | 55 | 0 |
| `additionalEventData` 키가 있는 이벤트 수 | 15 | 0 |

금지 낱말: `alice`, `attacker`, `backdoor`, `bar`, `bob`, `demo`, `dummy`, `evil`, `example`, `exfiltrate`, `exfiltration`, `fake`, `foo`, `hacker`, `malicious`, `nuke`, `pwncloud`, `ransom`, `sample`, `test`, `testing`, `victim`. 문자열 값만 검사하고 키 이름은 검사하지 않는다. 낱말은 구분자, camelCase 경계, 글자와 숫자 경계로 쪼갠다.

## 출처 분류기 관문 (서식 특징 + 리소스 이름 특징, `rp_key`·`arn_prefix` 제외. 단위 수준 순열 검정)

| 비교 | 구분 | 단계 | 단위 기준 점수 | 무작위 평균 | 무작위 95% 상한 | p값 | 이벤트 기준 점수(참고) | 기존 0.55 기준(참고) | 단위 수 |
|---|---|---|---|---|---|---|---|---|---|
| stratus vs panther+elastic | 필수 | 치환 전 | 1.000 | 0.497 | 0.554 | 0.002 | 1.000 | 1.000 [1.000, 1.000] 실패 | 208 |
| stratus vs panther+elastic | 필수 | 치환 후 | 0.541 | 0.499 | 0.552 | 0.096 | 0.512 | 0.500 [0.431, 0.619] 통과 | 208 |
| stratus vs elastic | 필수 | 치환 전 | 1.000 | 0.498 | 0.572 | 0.002 | 1.000 | 1.000 [1.000, 1.000] 실패 | 124 |
| stratus vs elastic | 필수 | 치환 후 | 0.496 | 0.492 | 0.560 | 0.459 | 0.530 | 0.498 [0.369, 0.656] 통과 | 124 |
| stratus vs panther | 개발용 한계(보고만) | 치환 전 | 1.000 | 0.495 | 0.573 | 0.002 | 1.000 | 1.000 [1.000, 1.000] 실패 | 120 |
| stratus vs panther | 개발용 한계(보고만) | 치환 후 | 0.614 | 0.492 | 0.570 | 0.002 | 0.571 | 0.573 [0.430, 0.721] 실패 | 120 |

필수 비교는 공격 대 정상 본 풀 전체(Panther 본 + Elastic 본)와 공격 대 채점용 본 풀(Elastic 본)이다. 공격 대 개발용 본 풀(Panther 본)은 개발용 한계로 보고만 한다. "기존 0.55 기준"은 이벤트 단위 점수가 0.55 이하이고 95% 구간이 0.50을 포함하는지로, 관문이 아니라 참고다.

## 참고 (관문 아님): 내용 차이와 한계

`rp_key`(요청 매개변수 키 이름)와 `arn_prefix`(ARN 접두 형태: 서비스, 리전 칸, 계정 칸)는 어떤 API를 어떤 대상에 불렀는지를 담는 행동 차이라서 관문에서 뺐다. 아래는 그 값을 숨기지 않고 남긴 것이다(본 풀 기준).

| 분류기 | 비교 | 치환 전 | 치환 후 |
|---|---|---|---|
| 모든 특징 | stratus vs panther+elastic | 1.000 [1.000, 1.000] | 0.621 [0.474, 0.764] |
| 모든 특징 | stratus vs elastic | 1.000 [1.000, 1.000] | 0.492 [0.378, 0.644] |
| 모든 특징 | stratus vs panther | 1.000 [1.000, 1.000] | 0.698 [0.551, 0.851] |
| `arn_prefix` 단독 | stratus vs panther+elastic | 0.501 [0.352, 0.655] | 0.501 [0.352, 0.655] |
| `arn_prefix` 단독 | stratus vs elastic | 0.442 [0.327, 0.595] | 0.442 [0.327, 0.595] |
| `arn_prefix` 단독 | stratus vs panther | 0.786 [0.695, 0.850] | 0.786 [0.695, 0.850] |
| `rp_key` 단독 | stratus vs panther+elastic | 0.743 [0.578, 0.847] | 0.743 [0.578, 0.847] |
| `rp_key` 단독 | stratus vs elastic | 0.765 [0.620, 0.850] | 0.765 [0.620, 0.850] |
| `rp_key` 단독 | stratus vs panther | 0.775 [0.623, 0.879] | 0.775 [0.623, 0.879] |

리소스 이름 낱말(`res_tok`)과 요청 매개변수 키(`rp_key`), ARN 접두(`arn_prefix`)를 모두 뺀 서식 특징만의 값:

| 비교 | 치환 전 | 치환 후 |
|---|---|---|
| stratus vs panther+elastic | 1.000 [1.000, 1.000] | 0.485 [0.414, 0.605] |
| stratus vs elastic | 1.000 [1.000, 1.000] | 0.481 [0.382, 0.617] |
| stratus vs panther | 1.000 [1.000, 1.000] | 0.492 [0.389, 0.630] |

## 특징군 하나만 쓴 분류기 (치환 후 균형 정확도, 상위)

| 비교 | 특징군별 |
|---|---|
| stratus vs panther+elastic | `rp_key` 0.743, `res_tok` 0.684, `kind` 0.676, `has` 0.558, `top_key_order` 0.558, `top_keyset` 0.558 |
| stratus vs elastic | `rp_key` 0.765, `kind` 0.708, `event_type` 0.651, `res_tok` 0.626, `ua_family` 0.588, `ua_kind` 0.588 |
| stratus vs panther | `arn_prefix` 0.786, `rp_key` 0.775, `res_tok` 0.697, `has` 0.628, `top_key_order` 0.628, `top_keyset` 0.628 |

## 상위 특징 (관문 분류기를 전체 데이터에 적합, 계수 절댓값 상위)

- stratus vs panther+elastic 치환 전(상위 10): `region_shape=odd` (-1.16), `region_shape=standard` (+1.16), `akid_shape=other` (+0.84), `recipient_account_shape=random` (-0.64), `ui_account_shape=random` (-0.64), `region=us-east-1` (+0.59), `unsorted_keys:userIdentity=1` (+0.57), `akid_shape=AKIA` (-0.56), `top_key_order=awsRegion|eventCategory|eventID|eventName|eventSource|eventType|eventVersion|managementEvent|readOnly|recipientAccountId|requestID|requestParameters|responseElements|sourceIPAddress|tlsDetails|userAgent|userIdentity` (-0.55), `top_keyset=awsRegion|eventCategory|eventID|eventName|eventSource|eventType|eventVersion|managementEvent|readOnly|recipientAccountId|requestID|requestParameters|responseElements|sourceIPAddress|tlsDetails|userAgent|userIdentity` (-0.52)
- stratus vs panther+elastic 치환 후(상위 20): `res_tok:ddd6c7b0e18f0e35f=1` (-1.65), `res_tok:instanceids=1` (-1.54), `ua_token:lang/python#3.13.15=1` (-1.44), `region=eu-west-3` (-1.27), `region=ap-southeast-2` (-1.23), `res_tok:userdata=1` (-1.19), `region=ap-east-1` (-1.11), `res_tok:00456a8d163f546ff=1` (-1.06), `res_tok:cfe23b1a7ceba6f86=1` (-0.99), `res_tok:9d40ccfc0ae91cfa5=1` (-0.99), `kind:requestParameters=empty_dict` (+0.89), `region=me-south-1` (-0.87), `region=eu-south-1` (+0.86), `res_tok:786a3a8b5c0d92ef4=1` (-0.85), `region=mx-central-1` (+0.80), `ua_token:lang/python#3.12.3=1` (+0.76), `ua_token:md/awscrt#0.31.1=1` (-0.75), `ua_token:aws-cli/2.33.20=1` (-0.75), `res_tok:xqzgagks=1` (-0.73), `res_tok:raxyjo=1` (-0.73)
- stratus vs elastic 치환 후(상위 20): `region=ap-southeast-2` (-1.61), `res_tok:instanceids=1` (-1.32), `res_tok:ddd6c7b0e18f0e35f=1` (-1.20), `ua_token:lang/python#3.13.15=1` (-1.11), `res_tok:786a3a8b5c0d92ef4=1` (-0.82), `ua_token:aws-cli/2.35.11=1` (+0.81), `region=ca-central-1` (+0.79), `res_tok:role=1` (-0.78), `region=us-east-2` (+0.78), `res_tok:00456a8d163f546ff=1` (-0.76), `region=ap-southeast-4` (-0.74), `region=ap-southeast-1` (-0.72), `region=mx-central-1` (+0.72), `res_tok:cfe23b1a7ceba6f86=1` (-0.71), `res_tok:9d40ccfc0ae91cfa5=1` (-0.71), `ua_token:Botocore/1.43.58=1` (-0.69), `ua_token:Boto3/1.43.58=1` (-0.69), `ua_token:md/Botocore#1.43.58=1` (-0.69), `res_tok:aws::iam::role=1` (-0.67), `ua_token:md/awscrt#0.32.2=1` (+0.67)
- stratus vs panther 치환 후(상위 20): `ua_token:lang/python#3.13.15=1` (-1.53), `res_tok:userdata=1` (-1.46), `region=eu-south-1` (+1.31), `res_tok:ddd6c7b0e18f0e35f=1` (-1.29), `res_tok:instanceids=1` (-1.29), `region=eu-west-3` (-1.08), `kind:requestParameters=empty_dict` (+1.02), `region=ap-east-1` (-0.96), `res_tok:enabled=1` (+0.93), `res_tok:vpc=1` (+0.88), `ua_token:md/installer#msi=1` (+0.86), `region=me-south-1` (-0.86), `res_tok:00456a8d163f546ff=1` (-0.86), `res_tok:modifying=1` (+0.85), `res_tok:01/=1` (+0.83), `ua_token:os/linux#5.15.0-1084-aws=1` (-0.82), `ua_token:aws-cli/2.34.32=1` (+0.80), `ua_token:md/awscrt#0.32.1=1` (+0.80), `res_tok:cfe23b1a7ceba6f86=1` (-0.80), `res_tok:9d40ccfc0ae91cfa5=1` (-0.80)

## 진단: 리소스 이름 토큰만 쓴 분류기 (관문 아님)

- 치환 전: 0.739 [0.595, 0.855]
- 치환 후: 0.684 [0.511, 0.803]
- 치환 후 상위 토큰: `res_tok:ddd6c7b0e18f0e35f=1` (-2.68), `res_tok:instanceids=1` (-2.09), `res_tok:userdata=1` (-1.96), `res_tok:786a3a8b5c0d92ef4=1` (-1.56), `res_tok:raxyjo=1` (-1.36), `res_tok:xqzgagks=1` (-1.36), `res_tok:woqomttukyb=1` (-1.24), `res_tok:casey.rossi=1` (-1.22), `res_tok:aws::kms::key=1` (+1.13), `res_tok:enabled=1` (+1.05)

## 판정

| 기준 | 구분 | 결과 |
|---|---|---|
| "stratus" 검색 0건 | 필수 | 통과 |
| 가짜 리전 0건, regions.json 밖 awsRegion 0건 | 필수 | 통과 |
| 금지 낱말 0건 | 필수 | 통과 |
| "go-sdk" 검색 0건 | 필수 | 통과 |
| `additionalEventData` 키가 있는 이벤트 0건 | 필수 | 통과 |
| 양성 대조: 치환 전 전체 비교의 p < 0.01 | 필수 | 통과 |
| 치환 후 p ≥ 0.05: stratus vs panther+elastic | 필수 | 통과 |
| 치환 후 p ≥ 0.05: stratus vs elastic | 필수 | 통과 |
| 치환 후 p ≥ 0.05: stratus vs panther | 개발용 한계(보고만) | 실패 |

필수 관문: 모두 통과

## 한계: 규칙으로 채운 봉투 필드 (원본에 없던 건수, 본 풀 기준)

| 출처 | 이벤트 | eventID | requestID | eventVersion | eventType | eventCategory | managementEvent | recipientAccountId | readOnly | requestParameters | responseElements | awsRegion | sourceIPAddress | userAgent |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| stratus | 311 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| panther | 84 | 0 | 1 | 0 | 0 | 53 | 23 | 0 | 17 | 4 | 23 | 0 | 0 | 0 |
| elastic | 94 | 3 | 3 | 0 | 3 | 19 | 93 | 3 | 18 | 0 | 0 | 0 | 0 | 0 |

## 규칙 추가 기록

이 절은 `python -m cth.leakcheck --stage units`를 다시 돌려도 지워지지 않는다(손으로 쓴 부분).

### 2026-11-03 규칙 4개 추가 (개정 2 이전, 출처 서식 차이를 지우는 규칙)

- **중첩 키 정렬.** 최상위 아래의 모든 객체 키를 알파벳순으로 정렬한다(최상위 키 순서는 CloudTrail 표준 순서). 이유: Stratus 로그는 모든 단계에서 키가 알파벳순이다(여러 키를 가진 객체 중 `userIdentity` 518/522, `requestParameters` 233/233, `responseElements` 90/90). Panther와 Elastic은 API가 내는 순서 그대로여서 같은 객체가 `userIdentity` 52%·34%, `requestParameters` 65%·61%만 정렬돼 있다.
- **리소스 ID 16진수 소문자화.** `i-`, `ami-`, `sg-`, `vol-` 등 `접두-16진수 8자리 또는 17자리`의 16진수 부분을 소문자로 바꾼다. 이유: Stratus가 ID를 가릴 때 대소문자를 섞어 `i-DDd6c7B0e18F0E35f` 같은 값이 나온다(혼합 대소문자 16진수 낱말 Stratus 280개, Panther 0개, Elastic 0개).
- **문서 예시 자리표시자 `EXAMPLE` 교체.** `EXAMPLE`(뒤에 붙은 대문자·밑줄 포함)을 같은 길이의 무작위 문자로 바꾼다. 이유: Panther 2건, Elastic 16건(약 12%)에 있고 Stratus에는 0건이다.
- **이메일이 낀 SSO 역할 이름은 관리형 이름으로 보지 않는다.** 이유: Stratus 원본이 SSO 역할 ARN을 잘못 합친 `AWSReservedSSOrandom...@gmail.com`이 1건 있다.
- 분류기 특징 `unsorted_keys:<필드>`, `mixed_case_hex_id`(존재할 때만 값이 있는 표식), eventVersion 통일(stratus·panther·elastic 최빈값 `1.08`).

### 2026-11-03 개정 2: 리소스 이름 가명화 (사용자 결정, `prereg.md` 6절)

**무엇을 바꾸고 무엇을 두는가.** 근거는 정규화 데이터 전체(Stratus·Panther·Elastic)의 `requestParameters`·`responseElements`·`resources`·`additionalEventData`·`errorMessage` 문자열 값을 키별로 훑은 결과(서로 다른 키 455종)다. 키 이름 목록은 `sanitize.py`의 `NAME_KEYS`이고, 테스트(`tests/test_sanitize.py`의 `test_aws_defined_names_are_kept` 등)로 경계를 고정했다.

- **바꾼다 (사용자가 정한 이름).** 아래 키의 문자열 값(리스트면 각 원소): 사용자·그룹·역할·정책·가상 MFA 이름, 버킷 이름과 S3 객체 키와 복사 원본(`x-amz-copy-source`), 함수·로그 그룹·로그 스트림 이름, 비밀 ID, SSM 매개변수 이름과 문서 이름, RDS 식별자(인스턴스·클러스터·스냅샷·글로벌 클러스터·보안 그룹·서브넷 그룹·DB 이름·마스터 사용자), RDS 엔드포인트 이름, 트레일·스택·저장소·테이블·데이터베이스·워크그룹 이름, 경보 이름, 문 ID(`Sid`), 키 쌍 이름, 세션 이름, 설명 계열(`description`, `groupDescription`, `dBSubnetGroupDescription`, `comment`), 태그 값(`value`, `values`), 태그 키(필터 이름 제외, 같은 객체에 `value`·`values`가 있으면 태그·필터로 본다), 그리고 `name`·`id` 같은 범용 이름 칸.
- **바꾼다 (이름이 다른 문자열 안에 든 경우).** 모든 ARN의 리소스 부분(유형 낱말과 ID는 두고 이름 경로 조각만), S3 가상 호스트와 RDS 엔드포인트의 첫 칸, SQS URL의 큐 이름, SSH 공개키 끝 주석, 같은 단위 안에서 위 키로 나온 이름(4자 이상)이 `errorMessage`·정책 JSON 같은 자유 문장 안에 든 경우. 주체 이름(기존 규칙 5)이 다른 문자열의 일부일 때(`christophe-<해시>`)도 같이 바꾼다.
- **둔다 (AWS가 정한 것).** 관리형 정책 ARN(계정 칸이 `aws`)과 `aws/…` KMS 별칭, `AWS-…`·`AWS…`·`aws-…` 관리형 접두 이름(`AWSServiceRoleFor*`, `AWSReservedSSO_*`, `AWS-RunShellScript`, `aws-go-sdk-*` 세션), `default`·`default.*`·`default:*`·`default-*`, `/aws/<서비스>/` 로그 그룹 접두, ARN 경로의 `service-role`·`aws-service-role`·`aws-reserved`·`user`·`role`, 서비스 주체와 서비스 호스트(`*.amazonaws.com`), 리소스 ID(`i-`·`vpc-`·`sg-` 등), UUID와 16진수 해시, 숫자, 40자 이상 불투명 토큰, AZ 이름, 인스턴스 상태 열거값, 필터 이름(`*-id`, `tag-key`, `InstanceIds`, `tag:*`), 태그 키 `Name`, eventName·eventSource·eventType·eventCategory·errorCode·apiVersion·eventVersion, 이름 칸이 아닌 키의 값 전체(엔진, 인스턴스 유형, 상태, 암호 스위트 같은 열거형).
- **새 이름의 모양.** 값을 `[A-Z]+` 약어, `Capitalized`, 소문자 낱말, 숫자 덩어리로 쪼개 영문 낱말마다 같은 길이·같은 대소문자 모양의 무작위 영문자로 바꾼다. 구분자(`-`, `_`, `.`, `/`, `:`)와 숫자 덩어리는 그대로다. 같은 낱말은 한 단위 안에서 같은 토큰이다(`prod-alpha-db`와 `prod-beta-db`는 첫 낱말과 끝 낱말이 같다). 공격·정상·Stratus 이름 모두 같은 생성기를 쓴다. 한 번 만든 토큰은 다시 바꾸지 않는다(같은 값이 여러 위치에 나와도 일관).
- **Stratus 이름.** 이전 규칙은 `stratus` 낱말을 든 낱말 전체를 `발음 가능한 두 낱말-16진 6자리`로 바꿨다. 이 모양 자체가 Stratus 전용이라 서식 단서였다. 이제 `stratus-red-team`(`StratusRedTeam`, `stratus_red_team` 포함) 글자를 지우고 남은 부분(`ct-stop-trail-buykxbqejv`처럼 기법 이름 조각이 든 것)을 같은 생성기로 바꾼다. 남은 부분이 없으면 5~9자 무작위 낱말 하나다. 기법 이름 조각이 사라지는 것은 부작용이 아니라 목적이다(리소스 이름이 정답 기법을 알려 주고 있었다).
- **`rp_key`·`arn_prefix`는 건드리지 않는다.** 객체 키 이름은 바꾸지 않고(Stratus 낱말이 든 키만 예외), ARN은 `arn:파티션:서비스:리전:계정` 다섯 칸을 두고 리소스 부분만 바꾼다. `test_names_inside_arns_are_replaced_and_arn_shape_is_kept`가 ARN 접두 모양 보존을 확인한다.
- **금지 낱말.** 사용자 목록: `malicious`, `test`, `testing`, `bob`, `alice`, `example`, `demo`, `sample`, `dummy`, `fake`, `foo`, `bar`, `evil`, `attacker`, `hacker`. **데이터에서 찾아 더한 7개:** `backdoor`(Lambda 권한 문 ID `backdoor`, IAM 사용자 `pwncloud-backdoor-user`), `exfiltration`·`exfiltrate`(RDS 스냅샷 이름 `exfiltration`, SNS 주제 `pwncloud-data-exfiltration`, 설명 문장), `pwncloud`(Elastic 시험 자원 이름 접두), `ransom`(SSM 문서 `EncryptFilesAndUploadRansomNote`), `victim`(버킷 `victim-data-bucket`), `nuke`(수명 주기 규칙 ID `nuke-cloudtrail-logs-after-1-day`). 모두 시험·공격 시연 자료에서 온 서식 낱말이고 정상 쪽 AWS 정의 값에는 나오지 않는다. 이름 가명화 뒤에 남은 금지 낱말은 문자열 값(키 제외)에서 낱말 단위로 무작위 토큰으로 바꾼다(`scrub`). 이 검사가 판정 표의 "금지 낱말 0건"이다. 치환 전 294개 이벤트에서 치환 후 0개.
- **고친 결함.** (1) 인스턴스 프로파일 세션 이름(`i-…`)을 사람 이름 가명(`emery.garcia`)으로 바꾸던 문제: `instanceIds`에 사람 이름이 들어가 있었다. 이제 세션 이름이 인스턴스 ID 모양이면 이름으로 보지 않는다. (2) 40자 이상 이름이 "불투명 토큰"으로 오인되어 가명화되지 않던 문제(정규식에 `-`·`_`가 들어 있었다). 이름 가명화 뒤 첫 실행에서 `dBClusterIdentifier` 값이 그대로 남은 것으로 발견했고 정규식을 고쳐 해결했다. (3) `admin`·`master`·`postgres`는 AWS가 정한 이름이 아니라 사용자가 고른 마스터 사용자 이름이라서 유지 목록에서 뺐다(정상 11개 단위에서 반복돼 분류기 단서였다).
- **기존 테스트 변경.** 이름이 가명화되므로 호스트 접두와 역할 이름을 원문 그대로 기대하던 단언 2곳을 치환 표(`submap["resource_name"]`) 기준으로 바꿨고, 이름 어휘 테스트는 새 생성기의 모양(`[a-z]{6}-[a-z]{6}`)으로 바꿨다. 나머지 기존 테스트는 그대로 통과한다.

### 새 관문 시도별 수치 (치환 후 균형 정확도 [95% 구간], 서식+이름 특징, `rp_key`·`arn_prefix` 제외)

모든 시도에서 "stratus" 검색 315에서 0, 가짜 리전 문자열 312에서 0, regions.json 밖 awsRegion 313에서 0, 금지 낱말 294에서 0, 치환 전(전체) 1.000이었다.

| 시도 | 변경 | 전체 | 개발용 풀(Panther) | 채점용 풀(Elastic) |
|---|---|---|---|---|
| A | 이름 가명화 첫 구현(40자 이상 이름 미처리 결함 있음) | 0.600 [0.474, 0.743] | 0.680 [0.563, 0.839] | 0.640 [0.483, 0.803] |
| B | 결함 수정, `admin` 등 유지 해제, 주체 이름 부분 일치 | 0.630 [0.480, 0.800] | 0.676 [0.557, 0.832] | 0.638 [0.483, 0.803] |

판정: 세 비교 모두 실패. 참고(관문 아님)로 모든 특징 0.651 / 0.847 / 0.667, `rp_key` 단독 0.757 / 0.775 / 0.729, `arn_prefix` 단독 0.717 / 0.852 / 0.475(전체 / Panther / Elastic).

### 검사기 진단: 점추정이 시드에 따라 크게 움직이고, 남은 신호는 이름이 아니다

아래는 같은 데이터를 단위별 난수 시드만 바꿔 다시 치환한 진단이다(운영 시드는 바꾸지 않았다. 보고용 수치이고 관문 판정에 쓰지 않는다).

1. **영(零) 신호 기준선이 0.55 근처다.** 치환기가 라벨과 무관하게 무작위로 채우는 `region`·`ua_token` 특징만으로 분류기를 만들어 시드 8개로 돌렸더니 균형 정확도 평균이 전체 0.547(범위 0.450~0.687), Panther 비교 0.584(0.434~0.731), Elastic 비교 0.525(0.395~0.730)였다. Stratus는 한 단위가 이벤트 약 9건을 같은 무작위 값으로 묶고 Panther는 단위 하나가 이벤트 한 건이라서 생기는 편향과 분산이다. 정보가 전혀 없는 데이터에서도 Panther 비교의 평균(0.584)이 기준선 0.55를 넘는다. 개정 2 이전 표(0.503 / 0.535 / 0.490)가 낮게 나온 것도 이 분산의 한쪽 끝이었다.
2. **관문 분류기의 시드 변동.** 운영 시드 포함 5개 시드에서 전체 0.480~0.667(평균 0.576), Panther 0.588~0.721(0.651), Elastic 0.434~0.638(0.551).
3. **무작위 칸(`region`, `ua_token`)을 뺀 관문 분류기는 안정적으로 높다.** 운영 시드 0.678 [0.51, 0.80] / 0.795 [0.65, 0.90] / 0.725 [0.57, 0.82], 5개 시드 평균 0.705 / 0.789 / 0.689(범위 0.667~0.814). 잡음 특징이 실제 신호를 희석해 점수를 낮추고 있었다. 여기에서 `res_tok`까지 빼도 평균 0.713 / 0.779 / 0.774로 그대로다. 즉 남은 신호는 이름 낱말이 아니다.
4. **남은 신호의 정체(계수·단독 점수).** `akid_shape=absent`(정상에만 `accessKeyId`가 없는 이벤트: 콘솔 로그인, 서비스 호출, Panther 시험 자료의 불완전한 신원. 이벤트의 65/227건 대 1/311건), `kind:requestParameters=empty_dict`, `ua_kind`(정상에만 서비스·브라우저·없음 UA), `res_tok:instanceids`·`res_tok:userdata`(Stratus가 부르는 SSM·EC2 API가 쓰는 AWS 정의 값), 정상에만 반복되는 AWS 정의 값(`sigv4`, `authheader`, TLS 암호 스위트 낱말, `mysql`, `default`, RDS 열거값). 이름에서 온 낱말은 반복 목록(2개 이상 단위에 나오는 토큰)에서 사라졌다. 특징군 하나만 쓴 값: Panther 비교 `akid_shape` 0.780, `kind` 0.689, `ua_family` 0.651, `res_tok` 0.693.

### 현재 상태 (2026-11-03 시점. 이후는 아래 개정 3 참고)

새 관문의 세 비교가 모두 통과하지 못했다. `python -m cth.build`는 실행하지 않았다. 관문 정의는 바꾸지 않았다.

### 2026-11-04 개정 3: 관문 측정, 치환 규칙, 정상 풀 구성 (사용자 결정, 근거는 `docs/leak-diagnosis.md`)

결과를 본 뒤 관문 정의를 다시 바꾼 것이다. 채점용 케이스는 아직 만들어지지 않았고 그 내용을 본 적이 없다. 이 정의가 마지막이며 결과를 본 뒤 기준을 낮추거나 비교를 빼거나 바꾸지 않는다.

- **수정 1. 관문을 단위 수준 순열 검정으로 바꿨다.** 이유: 신호가 없어도 Elastic 비교는 약 35% 확률로 0.55를 넘었고, 이벤트 한 줄마다 한 표라서 이벤트가 몰린 공격 단위 9개가 점수를 좌우했다(진단 2.1, 2.2절). 이제 단위 다수결 균형 정확도(교차검증 시드 0~4 평균)를, 출처 라벨을 단위 단위로 섞은 무작위 분포와 비교해 p ≥ 0.05면 통과한다. 양성 대조는 치환 전 전체 비교의 p < 0.01이다. 이벤트 기준 점수와 기존 0.55 기준은 참고로 남겼다.
- **수정 2. SDK 기본 세션 이름(`aws-go-sdk-<숫자>`)을 가명화한다.** 이유: 공격 도구(Go SDK)의 지문이고 배정된 UA와 모순됐다(진단 2.5, 2.6절). 문자열 검사에 "go-sdk 0건"을 더했다.
- **수정 3. `additionalEventData`를 모든 이벤트에서 뺀다.** 이유: 수집 경로 흔적이 정상 쪽에만 있었다(진단 2.5절). 문자열 검사에 "이 키가 있는 이벤트 0건"을 더했다.
- **수정 4. 정상 풀을 본 풀로 한정한다.** 이유: 공격은 액세스 키를 쓴 CLI·SDK 호출이 거의 전부인데 정상 풀에는 콘솔 로그인, 서비스 호출, 브라우저 호출, 키 없는 이벤트가 섞여 있었고, 이것은 지울 서식이 아니라 행동 차이였다(진단 2.3, 2.4절). 본 풀 정의는 `cth.pool`(원본 값으로 판정)이고 관문의 정상 입력은 본 풀 이벤트만이다. 공격은 거르지 않는다. 빠진 이벤트는 보조 세트(`panther-aux`, `elastic-aux`)가 되며 누수 관문 대상이 아니다.
- **필수 비교와 한계 비교를 나눴다.** 필수: 공격 대 정상 본 풀 전체, 공격 대 채점용 본 풀(Elastic). 개발용 한계(보고만): 공격 대 개발용 본 풀(Panther). 이유: 점수는 봉인한 채점용 케이스에서만 나오고 규칙은 탐지 지식이 아니라 작업 절차라서 개발용 Panther 특징에 과적합할 여지가 작다(진단 수정 5, 선택 (가)).

#### 개정 3 결과 (순열 500회, 2026-11-04, 이 문서 위쪽 표가 원본)

- 필수 관문 모두 통과. 치환 후 단위 기준 점수(무작위 평균, 무작위 95% 상한, p): 정상 본 풀 전체 0.541(0.499, 0.552, p=0.096), 채점용 본 풀 Elastic 0.496(0.492, 0.560, p=0.459). 전체 비교의 p가 0.05에 가깝다는 점은 그대로 적어 둔다.
- 개발용 한계: Panther 본 풀 0.614(0.492, 0.570, p=0.002)는 우연과 구분된다. 진단 문서가 예상한 대로이고 관문이 아니라 한계로만 보고한다.
- 양성 대조: 치환 전 전체 비교 p=0.002(500회 중 무작위가 관측값을 넘은 경우 0). 문자열 검사(치환 전 -> 후): "stratus" 315 -> 0, 가짜 리전 312 -> 0, regions.json 밖 awsRegion 312 -> 0, 금지 낱말 179 -> 0, "go-sdk" 55 -> 0, `additionalEventData` 15 -> 0(본 풀 이벤트 기준).
- 개정 2의 "둔다" 목록에 있던 `aws-go-sdk-*` 세션 이름은 수정 2로 가명화 대상이 됐다. `AWS-RunShellScript`, `aws-service-role` 같은 AWS 정의 이름은 그대로다.

### 현재 상태 (2026-11-04, 개정 3 적용 후)

필수 관문(문자열 검사 전부, 양성 대조, 필수 비교 두 개 p ≥ 0.05)을 모두 통과했다. 재사용 배수 계산(`python -m cth.build --plan`)에서 채점용 분할이 3 이상이라 빌드 전에 사용자 결정이 필요하다(수치는 작업 보고에 있다). `python -m cth.build`는 실행하지 않았다.
