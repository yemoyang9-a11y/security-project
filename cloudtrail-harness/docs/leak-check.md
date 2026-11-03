# 누수 검사 결과 (단위 수준)

- 실행: `python -m cth.leakcheck --stage units` (2026-11-02 08:10 UTC)
- 단위: Stratus 36개(기법 단위, 공격), Panther 227개(이벤트 하나씩, 정상), Elastic 121개(파일 단위, 정상). 이벤트는 각각 311, 227, 136건.
- 통일한 eventVersion: `1.08` (입력 전체에서 가장 흔한 값)
- 분류기 특징에서 eventTime의 형식·값·존재 여부를 뺐다. 케이스를 만들 때 eventTime이 전부 새 시각으로 덮어쓰이므로, 출처별 시각 서식 차이는 가짜 단서가 되기 때문이다.
- 분류기: 특징 dict를 DictVectorizer로 벡터화한 로지스틱 회귀(class_weight=balanced), 단위 묶음 5겹 교차검증(GroupKFold, 셔플), 균형 정확도. 구간은 단위 재표본 1,000회 부트스트랩의 95% 구간이다. 계수의 양수는 알파벳순 두 번째 라벨(`benign`) 쪽이다.

## 문자열 검사

| 항목 | 치환 전 | 치환 후 |
|---|---|---|
| "stratus"(대소문자 무관)가 든 이벤트 수 | 315 | 0 |
| 가짜 리전 문자열(36종)이 든 이벤트 수 | 312 | 0 |
| `awsRegion`이 regions.json에 없는 이벤트 수 | 313 | 0 |

## 출처 분류기 (균형 정확도 [95% 구간])

| 비교 | 치환 전 | 치환 후 | 단위 수 |
|---|---|---|---|
| stratus vs panther+elastic | 1.000 [1.000, 1.000] | 0.544 [0.479, 0.666] | 384 |
| stratus vs panther | 1.000 [1.000, 1.000] | 0.869 [0.732, 0.955] | 263 |
| stratus vs elastic | 1.000 [1.000, 1.000] | 0.687 [0.521, 0.809] | 157 |

관문은 첫 행(전체)이다. 나머지 두 행은 개발용(Panther)과 채점용(Elastic) 정상 풀을 따로 본 참고값이다.

## 상위 특징 (계수 절댓값 상위)

- 치환 전: `region_shape=odd` (-1.32), `region_shape=standard` (+1.28), `top_key_order=awsRegion|eventCategory|eventID|eventName|eventSource|eventType|eventVersion|managementEvent|readOnly|recipientAccountId|requestID|requestParameters|responseElements|sourceIPAddress|tlsDetails|userAgent|userIdentity` (-0.70), `has:tlsDetails=1` (-0.69), `akid_shape=other` (+0.69), `ua_kind=other` (-0.68), `ui_account_shape=random` (-0.68), `akid_shape=AKIA` (-0.67), `recipient_account_shape=random` (-0.66), `top_keyset=awsRegion|eventCategory|eventID|eventName|eventSource|eventType|eventVersion|managementEvent|readOnly|recipientAccountId|requestID|requestParameters|responseElements|sourceIPAddress|tlsDetails|userAgent|userIdentity` (-0.66)
- 치환 후: `rp_key:filters=1` (-1.38), `rp_key:instanceId=1` (-1.28), `region=ap-southeast-2` (-1.16), `res_tok:test=1` (+1.12), `res_tok:instanceids=1` (-1.10), `res_tok:ddd6c7b0e18f0e35f=1` (-1.04), `arn_prefix:aws:iam:-:A=1` (-1.03), `ua_token:lang/python#3.13.13=1` (-0.98), `res_tok:cloudtrail=1` (+0.97), `region=ap-southeast-7` (-0.88), `rp_key:instancesSet=1` (-0.87), `res_tok:malicious=1` (-0.87), `region=me-south-1` (-0.85), `ua_token:lang/python#3.13.12=1` (+0.84), `arn_prefix:aws:ec2:R:A=1` (-0.83), `res_tok:bucket=1` (+0.82), `rp_key:bucketName=1` (+0.79), `region=il-central-1` (-0.78), `region=eu-central-2` (+0.76), `res_tok:00456a8d163f546ff=1` (-0.75)

## 진단: 리소스 이름 토큰만 쓴 분류기 (관문 아님)

- 치환 전: 0.754 [0.612, 0.875]
- 치환 후: 0.688 [0.522, 0.810]
- 치환 후 상위 토큰: `res_tok:ddd6c7b0e18f0e35f=1` (-2.87), `res_tok:instanceids=1` (-2.23), `res_tok:userdata=1` (-1.87), `res_tok:emery.garcia=1` (-1.62), `res_tok:test=1` (+1.46), `res_tok:bob=1` (+1.43), `res_tok:christophe=1` (-1.38), `res_tok:example=1` (+1.38), `res_tok:bucket=1` (+1.22), `res_tok:db=1` (+1.11)

## 판정

| 기준 | 결과 |
|---|---|
| "stratus" 검색 0건 | 통과 |
| 가짜 리전 0건 | 통과 |
| 치환 후 균형 정확도 0.55 이하 | 통과 |
| 치환 후 95% 구간이 0.50 포함 | 통과 |
| 치환 전 균형 정확도 0.9 이상(양성 대조) | 통과 |

## 한계: 규칙으로 채운 봉투 필드 (원본에 없던 건수)

| 출처 | 이벤트 | eventID | requestID | eventVersion | eventType | eventCategory | managementEvent | recipientAccountId | readOnly |
|---|---|---|---|---|---|---|---|---|---|
| stratus | 311 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| panther | 227 | 31 | 48 | 29 | 2 | 147 | 114 | 8 | 89 |
| elastic | 133 | 4 | 7 | 1 | 7 | 50 | 132 | 7 | 45 |

## 규칙 추가 기록

(없음)
