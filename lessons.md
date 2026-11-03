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
