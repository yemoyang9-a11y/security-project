# lessons

## 2026-11-01 조사 서브에이전트가 600초 무진행으로 중단됨

- 문제: deep-research의 규칙·데이터셋 조사 서브에이전트가 `Agent stalled: no progress for 600s (stream watchdog did not recover)`로 실패했고, 노트 파일을 하나도 남기지 않았다. 재시도 중에는 Claude Code 세션이 끝나면서 서브에이전트도 같이 멈췄다.
- 원인: 확인하지 못했다.
- 검증된 해결책:
  1. 재시도 프롬프트에서 다른 조사가 이미 확인한 사실을 빼 범위를 좁혔다. 도구 호출을 약 25회로 제한하고, 대용량 저장소 clone을 금지하고, 질문 하나를 끝낼 때마다 노트 파일에 덧붙여 저장하게 했다. 세션이 끊긴 뒤에도 Q1·Q2가 파일에 남아 있었다.
  2. 멈춘 서브에이전트에 SendMessage로 남은 질문(Q3~Q5)만 지정해 재개했고, 조사가 완료됐다.
- 관련 파일: `docs/research_notes/CloudTrail AI 탐지 유사 프로젝트 차별화/rules_and_datasets.md`

## 2026-11-02 claude -p 격리: --bare는 구독 로그인에서 실패하고 --safe-mode는 MCP를 끈다

- 문제: 실험군이 사용자 전역 CLAUDE.md·플러그인·훅을 받지 않게 격리해야 한다. `--bare`는 `Not logged in · Please run /login`으로 실패했다. `--safe-mode`는 카나리아를 막았지만 `--mcp-config`로 준 서버까지 꺼서 `mcp_servers`가 0개였다.
- 원인: `--bare`는 OAuth·키체인을 읽지 않고 `ANTHROPIC_API_KEY`나 apiKeyHelper만 인증으로 쓴다(도움말 원문). `--safe-mode`는 MCP 서버를 사용자 설정과 함께 비활성화한다.
- 검증된 해결책: `-p --restricted --tools "" --strict-mcp-config --settings '{"outputStyle":"default"}'`. 카나리아가 사라지고, 훅 이벤트가 없고, 플러그인은 `@builtin`뿐이고, `--mcp-config` 서버(NVD)가 연결되어 실제 도구 호출이 성공했다. 격리 없는 대조 호출은 카나리아가 나오고 입력이 약 31만 토큰($1.24)이었다.
- 관련 파일: `cloudtrail-harness/docs/env-check.md`

## 2026-11-02 mitre-attack-mcp가 시작되지 않음 (better-sqlite3 바이너리 없음)

- 문제: `npm install --ignore-scripts`로 설치한 `mitre-attack-mcp@1.0.1`이 `Could not locate the bindings file`로 죽는다(MCP 연결이 `server closed the connection`으로만 보인다).
- 원인: 이 서버가 쓰는 `better-sqlite3@11.10.0`은 Node 24(ABI 137)용 사전 빌드 바이너리가 GitHub 릴리스에 없다(HTTP 404). 설치 스크립트를 실행해도 컴파일로 넘어가는데 이 컴퓨터에는 C++ 컴파일러가 없다.
- 검증된 해결책: `package.json`에 `"overrides": {"better-sqlite3": "12.1.0"}`(Node 24 바이너리가 있는 가장 낮은 버전)를 두고 `npm install --ignore-scripts` 뒤 `npm rebuild better-sqlite3`. 서버가 시작해 도구 29개를 돌려주고, v18.1 STIX에서 `T1562.008`은 조회되며 v19에만 있는 `T1685.002`는 `Technique not found`가 나왔다. 서버는 캐시 DB를 `os.homedir()/.cache/mitre-attack-mcp`에 쓰므로 `USERPROFILE`/`HOME`을 격리 폴더로 줘야 한다.
- 관련 파일: `cloudtrail-harness/tools/package.json`, `cloudtrail-harness/arms/mcp/c1.json`

## 2026-11-02 Windows에서 자식 Python의 stdin/stdout이 cp949라 한글이 깨짐

- 문제: 가짜 MCP 서버(자식 Python)에 한글 인자를 보냈더니 `\udced...` 같은 깨진 문자열이 돌아왔다.
- 원인: Windows에서 자식 Python 프로세스의 stdin·stdout 기본 인코딩이 로캘(cp949)이다. 보내는 쪽(UTF-8)은 맞았다.
- 검증된 해결책: 자식 코드 첫머리에서 `sys.stdin.reconfigure(encoding="utf-8")`, `sys.stdout.reconfigure(encoding="utf-8")`. 한글 왕복 테스트가 통과했다. Node 서버(실제 MCP)는 UTF-8이라 해당 없다.
- 관련 파일: `cloudtrail-harness/tests/fixtures/fake_mcp.py`

## 2026-11-02 rsigma 매치 출력에 이벤트 식별자가 없고, Records 래퍼는 --jq가 필요함

- 문제: `rsigma engine eval` 매치 한 줄(`rule_title`, `level`, `tags`, `matched_fields`)만으로는 어느 이벤트가 걸렸는지 알 수 없다. `{"Records":[...]}` 파일은 0건으로 끝난다.
- 검증된 해결책: `--include-event`를 주면 매치에 이벤트 원문(eventID 포함)이 붙는다. 래퍼는 `--jq '.Records[]'`를 줘야 1건이 매치된다(없으면 0건). SigmaHQ CloudTrail 규칙 58개를 Stratus 311건에 돌려 81건 매치(그중 69건이 `level: low`인 `AWS STS AssumeRole Misuse`).
- 관련 파일: `cloudtrail-harness/tests/fixtures/rsigma-output-sample.txt`

## 2026-11-02 데이터 수가 문서와 다름 (Elastic 픽스처, Panther 라이선스 파일)

- 문제: Elastic 픽스처가 "127개"라고 알려졌으나 `test-*.log`는 121개였다. Panther 라이선스 파일이 `LICENSE`가 아니라 `LICENSE.txt`였다.
- 원인: 127은 `-expected.json`을 제외한 파일 수(로그 121 + 설정 yml 6)였다. 조사 노트에도 "127 non-expected fixture files"로 적혀 있었다.
- 검증된 해결책: 실제 테스트 로그 수 121을 기준으로 삼고 `normalize.py`의 기대값과 테스트를 121로 고쳤다. Panther 정상 이벤트도 문서의 "약 253건"이 아니라 227건이다(465건 중 제외 사유별 건수는 `data/clean/counts.json`).
- 관련 파일: `cloudtrail-harness/data/clean/counts.json`, `cloudtrail-harness/docs/prereg.md`

## 2026-11-03 출처 분류기 검사가 정보 없는 특징만으로도 0.55를 넘음 (단위 크기 불균형)

- 문제: 누수 검사의 "균형 정확도 ≤0.55" 기준이 정보가 전혀 없는 특징에서도 자주 실패한다. 치환기가 라벨과 무관하게 무작위로 채우는 `region`·`ua_token`만으로 분류기를 만들었더니, 시드 8개 평균이 전체 비교 0.547, 공격 대 Panther 0.584, 공격 대 Elastic 0.525였고 범위가 0.395~0.731이었다.
- 원인: 공격 단위(Stratus 기법 하나)는 이벤트 약 9건이고 Panther 단위는 이벤트 1건이라, 이벤트 행으로 학습하면 단위 크기 편향과 분산이 생긴다. 점추정 하나가 시드에 따라 0.43~0.72로 움직인다.
- 검증된 해결책(2026-11-04): 고정 임계값 대신 **단위 수준 순열 검정**으로 판정한다. 이벤트 행으로 학습하고 단위 묶음 교차검증으로 예측한 뒤 단위 다수결(동률은 확률 평균)로 단위 기준 점수를 내고, 출처 라벨을 단위 단위로 섞어 같은 점수를 200~500번 구해 p값을 낸다. 합성 데이터 테스트에서 정보 없는 특징은 통과(p 큼), 출처를 완벽히 가르는 특징은 실패(p 최소)였고, 치환 전 실제 데이터의 양성 대조는 p=0.002였다. 라벨을 섞은 가짜 데이터 16개로 보정을 확인했을 때 p<0.05는 0개였다. 진단 문서의 수치(전체 0.563, Panther 0.732, Elastic 0.540)를 직접 재현했다(0.555 / 0.729 / 0.541, 판정 동일).
- 관련 파일: `cloudtrail-harness/docs/leak-check.md`, `cloudtrail-harness/src/cth/leakcheck.py`

## 2026-11-03 --json-schema는 $schema 선언이 있으면 거부함

- 문제: 스키마에 `"$schema": "https://json-schema.org/draft/2020-12/schema"`를 넣었더니 `claude -p --json-schema`가 `Error: --json-schema is not a valid JSON Schema: no schema with key or ref "https://json-schema.org/draft/2020-12/schema"`로 모델 호출 전에 실패했다(7개 실험군 모두, 비용 0).
- 원인: CLI 안의 스키마 검증기가 Draft 2020-12 메타 스키마를 알지 못한다.
- 검증된 해결책: 스키마에서 `$schema` 줄을 지운다. 다시 돌린 7회 호출이 모두 정상 시작했다(`jsonschema.Draft202012Validator.check_schema`로는 여전히 유효).
- 관련 파일: `cloudtrail-harness/arms/common/schema.common.json`, `schema.rules.json`, `docs/arms.md`

## 2026-11-04 aws- 접두어 예외가 SDK 기본 세션 이름(공격 도구 지문)을 지켜 줌

- 문제: 치환 후에도 `aws-go-sdk-<19자리 숫자>` 세션 이름이 Stratus 이벤트 55건에 남았다. Stratus는 Go로 만든 도구이고 이 이름은 Go SDK의 기본값이라 공격 쪽에만 있는 지문이었다. 같은 이벤트 안에서 UA는 aws-cli나 boto3인데 세션 이름은 Go SDK라는 모순도 생겼다.
- 원인: `sanitize.py`의 `MANAGED_NAME_PREFIXES`에 `aws-`가 있어서 AWS가 정한 이름(`AWS-RunShellScript`, `aws-service-role`)과 함께 SDK 기본 세션 이름까지 가명화에서 제외됐다.
- 검증된 해결책: SDK 기본 세션 이름 모양(`aws-go-sdk|botocore-session|aws-sdk-java|dotnet|js` + `-` + 숫자 6자리 이상)을 관리형 이름 판정보다 먼저 잡아 가명화하고 숫자 덩어리는 유지한다. 치환 후 `go-sdk` 이벤트 55건에서 0건. `AWS-RunShellScript`, `aws-service-role`, `AWSServiceRoleFor*` 등은 전후 건수가 같았다. 한 단위 안에서 `roleSessionName`과 `assumedRoleUser.arn`의 같은 이름은 같은 가명이다.
- 관련 파일: `cloudtrail-harness/src/cth/sanitize.py`, `cloudtrail-harness/tests/test_sanitize.py`

## 2026-11-04 ProcessPoolExecutor를 stdin 스크립트로 실행하면 OSError가 남 (Windows)

- 문제: 표준 입력으로 넘긴 Python 스크립트에서 `ProcessPoolExecutor`를 쓰면 자식 프로세스가 `<stdin>`을 다시 불러오다 `OSError`가 난다.
- 원인: Windows의 spawn 방식은 자식에서 메인 모듈을 다시 불러오는데 stdin 스크립트는 파일이 없다.
- 검증된 해결책: `python -m cth.leakcheck`처럼 `-m` 또는 파일로 실행한다. 순열 작업 6개(비교 3 × 치환 전후)를 병렬로 돌려 500회 실행이 10분 51초에 끝났다.
- 관련 파일: `cloudtrail-harness/src/cth/leakcheck.py`

## 2026-11-05 정상 케이스를 묶으면 출처 필드가 제각각이라 "케이스 구조"로 공격이 구분됨

- 문제: 케이스 단계 누수 검사에서, 케이스 안의 계정·리전·주소·에이전트·주체 개수만 쓰는 분류기가 공격 케이스를 개발용 0.750, 채점용 0.712로 맞혔다. 개발용 케이스에서 직접 센 케이스당 서로 다른 값 개수는 소스 IP 공격 1.0 대 정상 7.0, 수신 계정 1.0 대 3.6, 리전 1.0 대 2.2였다.
- 원인: 정상 케이스는 낱개 픽스처 이벤트를 묶은 것인데 `cases.unify_principal`이 `userIdentity`만 하나로 통일하고 `sourceIPAddress`, `awsRegion`, `recipientAccountId`는 원본 그대로 두었다. 공격 케이스는 한 번의 실행이라 값이 하나뿐이다. 단위(이벤트) 수준 관문으로는 보이지 않고 케이스로 묶은 뒤에만 드러난다.
- 검증된 해결책: 케이스 조립 단계에서 행위자 이벤트의 IP·리전·수신 계정을 첫 행위자 이벤트의 값으로 통일한다(리전·계정은 이벤트 안 ARN·호스트·AZ 문자열도 같이 바꿈). 서비스 이벤트는 서비스 UA·호스트 IP·주체를 유지하고, 콘솔 이벤트는 브라우저 UA를 유지한다. 개발용 실제 풀에서 정상 본 케이스의 6개 값이 모두 1.00이 됐고, 케이스 구조 분류기가 개발용 0.750 → 0.600, 채점용 0.712 → 0.577로 내려갔다. 완전히 우연 수준이 되지는 않았다(공격 케이스의 주체 arn이 평균 1.4개).
- 관련 파일: `cloudtrail-harness/src/cth/cases.py`, `cloudtrail-harness/docs/cases-report.md`

## 2026-11-05 NVD 사이트는 curl을 막지만 Chrome은 통과함, 키 발급은 이메일 UUID 확인이 필요함

- 문제: `curl https://nvd.nist.gov/developers/request-an-api-key`가 Cloudflare 봇 방어로 HTTP 403(Attention Required)이었다.
- 원인: 사이트가 비브라우저 클라이언트를 막는다.
- 검증된 해결책: 사용자 Chrome(claude-in-chrome)으로 페이지를 열면 정상 로드된다(처음 몇 초는 빈 화면, 약 5초 기다림). 흐름: 요청 양식(조직명, 이메일, 조직 유형 `Personal Use / Not Listed`, 약관 상자를 끝까지 스크롤해야 나오는 동의 체크박스, Submit) → `nvd-noreply@nist.gov`가 보낸 메일의 UUID → `.../developers/confirm-api-key`에 이메일과 UUID 입력 → 키 표시. 키는 유효 200, 틀린 키 404 `Invalid apiKey.`로 확인했다. 키는 저장소 밖에 두고 공개하지 않는다.
- 관련 파일: `cloudtrail-harness/docs/tool-check.md`

## 2026-11-05 Claude Code는 --mcp-config의 env에 든 ${VAR}를 풀어서 MCP 서버에 넘겨 줌

- 문제: 비밀 키를 설정 파일에 적지 않고 MCP 서버에 넘기고 싶었다.
- 검증된 해결책: `--mcp-config` 파일의 서버 `env`에 `"NVD_API_KEY": "${NVD_API_KEY}"`로 쓰고, `claude` 프로세스 환경에 `NVD_API_KEY`를 넣으면 서버가 실제 값을 받는다. 길이만 보고하는 임시 MCP 서버로 확인했다(길이 36, UUID 모양, 자리표시자 문자열 아님). 러너는 `recipe.json`의 `env_from_files`로 저장소 밖 파일을 읽어 환경에 넣는다(`isolation.clean_env`).
- 관련 파일: `cloudtrail-harness/arms/mcp/c2.json`, `cloudtrail-harness/src/cth/isolation.py`

## 2026-11-05 문서를 만드는 Python 스크립트에서 경로의 \n이 줄바꿈이 됨 (Windows)

- 문제: 일반 문자열로 쓴 `C:\cth-run\secrets\nvd_api_key.txt`가 문서에서 `...secrets` 다음 줄 `vd_api_key.txt`로 끊겼다. 실행 중 `SyntaxWarning: invalid escape sequence '\c'` 경고가 단서였다.
- 원인: Python 일반 문자열에서 `\n`은 줄바꿈이고 `\c`·`\s`는 경고만 내고 그대로 남는다.
- 검증된 해결책: 백슬래시가 든 경로는 raw 문자열(`r"..."`)로 쓰거나 heredoc 안의 문서 본문을 파일에서 읽는다. 쓴 직후 `grep -n "^vd_api_key"` 같은 조각 검색으로 깨짐을 확인했고 두 문서를 고쳤다.


## 2026-11-07 러너의 완료 판정은 계약 지문을 보지 않아, 계약을 바꾼 뒤 그대로 다시 돌리면 한 건도 안 돎

- 문제: 공통 계약(스키마·과제 문장)을 고친 뒤 같은 명령으로 다시 돌리면 이미 끝난 캐시 때문에 호출이 0건이다.
- 원인: `cth.runner`의 `is_done`이 `runs/<split>/<실험군>/<케이스>/rep<k>.json`의 존재와 `status`만 본다. 캐시에 지문(`fingerprint`)이 기록되지만 완료 판정에는 쓰이지 않는다. 처음에는 문서에 "캐시 키에 계약 지문이 들어 있다"고 잘못 적었다가 코드를 직접 읽고 고쳤다.
- 검증된 해결책: 계약을 바꾸면 `runs/<split>`을 `runs/<split>-<이름>`으로 옮기고(삭제하지 않음) 다시 돌린다. 옮긴 뒤 호출이 실제로 실행되는 것을 로그로 확인했다. 실행할 케이스 목록은 시작 때 한 번 계산되므로, 겹치는 케이스 집합으로 작업자를 동시에 띄우지 않는다.
- 관련 파일: `cloudtrail-harness/src/cth/runner.py`, `cloudtrail-harness/docs/dev-full-run.md`

## 2026-11-07 Python 일반 문자열의 "\1"은 정규식 역참조가 아니라 제어문자 \x01이 됨

- 문제: `re.sub(r"\[(\d+)\]", ".\1", path)`처럼 치환 문자열을 raw로 쓰지 않으면 `[0]`이 `.` 다음에 제어문자가 붙은 값으로 바뀌어 경로 해석 테스트가 계속 실패했다.
- 원인: 치환 문자열 `".\1"`이 일반 문자열이라 `\1`이 8진 이스케이프(\x01)로 해석된다. 파일을 편집하는 heredoc 치환도 같은 이유로 조용히 아무 일도 하지 않았다.
- 검증된 해결책: 치환 문자열을 raw(`r".\1"`)로 쓴다. 고친 뒤 대괄호 인덱스 경로 테스트를 포함한 규칙 검사 테스트 89개가 통과했다.
- 관련 파일: `cloudtrail-harness/src/cth/checks/rules.py`(`_path_parts`)
