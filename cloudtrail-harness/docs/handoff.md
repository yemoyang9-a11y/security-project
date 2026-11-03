# 1단계 세팅 인수인계

작성 2026-11-02, 사용자 지시("작업 중단하고 handoff 작성")로 중단한 시점이다. 비밀값은 적지 않았다(NVD API 키는 쓰지 않았다).

## 한눈에 보기

1단계 17개 Task 중 **Task 1~3, 5~7은 끝났고, 4와 8~15는 코드까지 만들었지만 실제 데이터로 연결하는 통합이 남았고, 16과 17은 시작하지 않았다.** 봉인한 채점용 케이스는 아직 없다. **git 커밋은 한 번도 하지 않았다**(사용자가 승인한 상태).

확인 기준: 마지막 전체 `pytest`에서 429개 통과, 1개 실패였다. 실패한 1개(`test_normalize`)는 내가 기대값을 고치고 테스트를 안 고쳐서 생긴 것이라 고쳤고, 그 파일만 다시 돌려 11개 통과를 확인했다. **고친 뒤 전체를 다시 돌리지는 않았다.** 실제 `claude` CLI로 실험군을 돌려 본 적은 격리 프로브(15회)뿐이고, 만든 러너·실험군 설정은 가짜 CLI 테스트로만 확인했다.

## 사용자가 정한 것

- D1~D6 전부 추천안대로. D1 기법 정답은 36개 중 Stratus가 붙인 17개만, D2 규칙 있는 줄의 스키마에 검사용 필드 7개 추가, D3 Elastic은 Elastic License 2.0 문구와 NOTICE를 붙여 공개, D4 Apache-2.0, D5 설치 목록 승인, D6 이 세션에서 직접(Native).
- Task 사이에 멈추지 말고 끝까지, 사용자 의견이 필요한 것만 질문한다. 개발용 대량 LLM 실행도 호출 수만 보고하고 승인 없이 진행한다. 독립된 일은 서브에이전트로 병렬 개발해도 된다.
- 이번에 따로 승인받은 것: `better-sqlite3` 설치 스크립트 1개 실행(`C:\cth-run\tools` 안에서만), 사전 등록 확정(`docs/prereg.md`, sha256 `58e1dce57f21c912a270dcb7808e423ef9d82c047dbd52278e994343da081470`), 이후 동결 지점 커밋 자동 진행(push 제외).
- 사용자 전역 설정(`~/.claude/settings.json`, 전역 CLAUDE.md, 스킬, 플러그인)은 건드리지 않았다. 내가 쓴 메모리 파일은 `feedback-run-to-completion.md`와 `MEMORY.md` 한 줄이다.

## Task별 상태

| Task | 상태 | 산출물과 메모 |
|---|---|---|
| 1 환경 스모크 | 완료 | `docs/env-check.md`. 격리 레시피 확정(`--restricted`). LLM 호출 15회 |
| 2 골격·설치 | 완료 | `docs/install-log.md`, `pyproject.toml`, `uv.lock`, `tools/`. io 테스트 4개 |
| 3 데이터 받기 | 완료 | `data/raw/manifest.json`. 수 대조 결과는 아래 |
| 4 도구 스모크 | 부분 | rsigma, NVD, ATT&CK 서버는 각각 직접 확인. **`docs/tool-check.md` 미작성.** Claude를 통한 C1/C2 격리 확인 미실시 |
| 5 사전 등록 | 확정 | `docs/prereg.md` + `prereg.sha256`. 아래 "prereg 개정 필요" 참고 |
| 6 정규화 | 완료 | `data/clean/*.ndjson`, `counts.json` |
| 7 라벨·정답 | 완료 | `answers/gold.json`, `attack-crosswalk.json`, `invictus-*`, `docs/labels.md` |
| 8 누수 치환 | **서브에이전트 도중 중단** | `sanitize.py`(488줄), `leakcheck.py`(528줄), 테스트 있음, 풀 3개 있음. 둘 다 컴파일되고 테스트 통과. **완성도 미검증, 실제 데이터 검사(Step 5) 미실행, `docs/leak-check.md` 없음** |
| 9·10 케이스·분할·봉인 | 코드 완료 | 합성 입력 테스트 35개 통과. **실제 빌드 미실행** (`cases/`는 비어 있음) |
| 11 실험군 설정 | 코드·설정 완료 | `arms/`, `rules/rules-v0.md`. **S 참조 파일 미생성, `docs/arms.md` 없음** |
| 12 Sigma 실행기 | 코드 완료 | 23개 통과. 실제 개발용 케이스로 실행 안 함 |
| 13 실행기 | 코드 완료 | 가짜 CLI 테스트 27개 통과. 실제 CLI 시험 실행(Step 5) 미실시 |
| 14·15 검사기·지표 | 코드 완료 | 183개 통과. 실제 캐시로 통합 실행 안 함 |
| 16 개발용 실행·동결 | 미시작 | |
| 17 준비 완료 보고 | 미시작 | |

## 데이터 수 (실제값)

Stratus 36파일·311건, Invictus 55파일·2,900건, SigmaHQ 규칙 58개: 계획과 일치. Elastic은 계획의 127이 아니라 **121**(127은 설정 파일 6개를 합친 수), Panther 정상 이벤트는 "약 253"이 아니라 **227**(465건 중 제외 사유별 건수는 `data/clean/counts.json`, 소문자 키 비표준 이벤트 5건은 서식 단서를 막으려고 의도적으로 제외). 정답표는 36개 모두 전술이 있고, 기법 정답 수준은 하위기법 포함 13 / 상위만 4 / 없음 19로 D1 예상과 같다.

## 다음 작업 (이 순서를 권한다)

1. **커밋 #1.** 승인된 상태다. 대상은 `cloudtrail-harness/`, `docs/superpowers/`, `docs/phase1-setup-metaprompt.md`, `docs/phase1-status-explained.md`, `lessons.md`뿐이다. 기존 `lab/`, `.gitignore`, `README.md`, 다른 `docs/` 파일은 이전 작업이라 건드리지 않는다. STIX 파일(100MB)은 `cloudtrail-harness/.gitignore`가 제외하는지 `git check-ignore`로 먼저 확인한다. push는 하지 않는다. 커밋 끝에 `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`를 붙인다.
2. **`docs/tool-check.md` 작성.** 재료는 이미 있다: NVD 도구 5개 digest `9bf533edf1b14d2f18fd4a9b3232359bee43aaa9bcfa5a043ae696bd346f7657`, ATT&CK 도구 29개 digest `3886fa167fda4b8e136dad51f778af044e4862df33cc3d26734a7fa1cf810568`(원문은 `arms/_tools/*.tools.json`), rsigma 결과(`tests/fixtures/rsigma-*`), 빈 응답 모양(아래). 그다음 Claude로 C1/C2 격리를 확인한다(`init.tools`가 `mcp__attack__*`뿐인지, C2는 `mcp__nvd__*` 추가). 방법은 `env-check.md`의 S2 프로브와 같다.
3. **`metrics.py`의 `is_empty_tool_result`(42행)에 실제 모양을 추가하고 테스트를 더한다.** ATT&CK 서버: 본문이 `[]`, 또는 `Technique not found: …`, `Group not found: …`. NVD 서버: 본문에 `No CVEs returned.`가 있고 `structuredContent.totalCount`가 0, 또는 `isError: true`이면서 `Error: CVE … not found in NVD`. 지금 구현은 JSON 파싱 실패 시 무조건 "비어 있지 않음"으로 처리해서 이 모양들을 놓친다.
4. **prereg 개정.** 11절 "도구"의 ATT&CK 항목(동결 전 확정이라 적어 둠)을 위 모양으로 채우고, 개정 기록에 날짜를 남기고, `prereg.sha256`을 갱신한다.
5. **Task 8 마무리.** `sanitize.py`와 `leakcheck.py`를 계획의 Task 8 항목과 대조한다(인터페이스, 치환 규칙 1~10, 테스트 이름). **`build.py`에 eventVersion 연결이 없다.** `sanitize_unit(..., event_version=None)`은 인자를 안 주면 단위별 최빈값을 쓰는데, prereg는 전체 데이터의 최빈값 하나로 통일하라고 했다. `most_common_event_version`으로 전체 값을 구해 `build`가 넘겨야 한다. 그다음 `python -m cth.leakcheck --stage units`를 돌려 `docs/leak-check.md`를 만든다. 기준(검색 0건, 가짜 리전 0건, 균형 정확도 ≤0.55이고 신뢰구간이 0.50 포함)을 못 넘으면 치환 규칙을 더하고 다시 돈다.
6. **`python -m cth.build`로 케이스 실제 빌드(Task 10 Step 5).** 입력은 `data/clean/*.ndjson`, `answers/gold.json`, `data/pools/`. 결과 `docs/cases-report.md`에서 크기 분포, 크기 분류기가 우연 수준(0.50 포함)인지, 겹치는 기법 0개를 확인한다. 이 뒤로 `cases/test/` 내용은 열지 않는다. `build`는 기존 `cases/dev`, `cases/test`의 `*.json`을 지우고 다시 쓰므로 봉인 뒤에는 다시 돌리지 않는다. 누수 검사 재실행 결과를 보고서에 붙인다.
7. **Task 11 마무리.** `build_reference(v18, "IaaS")`로 `arms/S/attack-reference-v18.1.md` 생성(104개 기법, 약 46,072자 예상). 실험군별 `system-append.md`·fingerprint 계산, 실제 `forbidden_scan`, `docs/arms.md` 작성.
8. **실제 CLI 시험 실행(Task 13 Step 5).** 개발용 케이스 1개로 7개 실험군을 1회씩(7회). 확인할 것: 담당이 잠정값으로 둔 `--allowedTools`에 서버 둘을 쉼표로 이은 형태(C2, R+C2)가 통하는지, `$schema`가 든 스키마를 `--json-schema`가 받는지, `parse_stream`이 실제 스트림 모양과 맞는지, 호출당 시간·비용. 그다음 Sigma 실행(`python -m cth.sigma_arm --split dev`), `python -m cth.score --split dev`를 돌려 표가 만들어지는지만 본다.
9. **Task 16 개발용 실행(약 588회, 호출 수만 보고하고 승인 없이 진행) → 공통 계약 동결 → 규칙 다듬기 → 규칙·채점 코드 동결 → 커밋.** 한도에 걸리면 종료 코드 75로 멈추므로 같은 명령으로 이어 돌린다. 실제 케이스 수가 정해지면 호출 수를 다시 계산해 보고한다.
10. **Task 17.** `docs/readiness.md`(본 실행 예상 호출 수 = 채점용 케이스 수 × 21 + A 실행), 이 문서 갱신, 커밋. 봉인한 채점용 케이스의 본 실행은 하지 않는다. 사용자 승인 파일이 있어야 한다.

## 알려진 문제와 주의사항

- **prereg 개정 필요**(위 4번). 그 밖에 prereg에 적었지만 실제로 검증하지 않은 것: `--effort medium`이 결과에 미치는 영향, `--max-turns`가 실제로 호출을 끊는지.
- **NVD 속도 제한.** API 키 없이는 30초에 5회다. 모델이 NVD 도구를 연달아 부르면 C2 계열에서 도구 오류가 날 수 있다. 오류 원인을 따로 세어 보고할지, 사용자에게 무료 NVD API 키를 요청할지는 **사용자 판단이 필요한 결정**이다(`NVD_API_KEY` 환경 변수; 키를 받으면 MCP 설정 `env`에 넣되 저장소에 커밋하지 않는다).
- **ATT&CK 서버 캐시 공유.** 서버가 `C:\cth-run\mcphome\.cache\mitre-attack-mcp\attack.sqlite`를 쓴다. 러너를 병렬로(동시에 여러 프로세스) 돌리지 않는다. 이 서버는 하이픈이 든 검색어에서 `Error: no such column: no`를 낸다(서버 버그, 도구 오류로 세어짐).
- **`npm rebuild` 경고.** "설치 스크립트가 있는 패키지 2개가 아직 허용 목록에 없다"고 나왔다. `better-sqlite3`는 실행했고, 나머지 1개는 확인하지 않았다.
- **`better-sqlite3` 버전.** 서버가 원래 쓰던 11.10.0이 아니라 12.1.0으로 `overrides`했다(`tools/package.json`, `lessons.md`에 이유). 바이너리 sha256 `855d355bdbfd52c5508942fb98fcfe1d4f999136496a3fb060069f4aa79596e5`. `docs/install-log.md`에는 아직 반영하지 않았다.
- **계획서가 현실과 어긋난 곳.** Task 12의 시그니처와 경로가 구현에서 바뀌었다: `sigma_case_result(case, matches, policy)`(v18/v19 인자 없음), 결과는 케이스마다 rsigma를 한 번씩 돌려 `runs/<split>/A-<arm>/<case_id>/rep1.json`에 쓴다. 쌍둥이 케이스가 원본과 같은 eventID를 가질 수 있어서다. 계획서 본문은 고치지 않았다. Task 3의 `fetch_source` 반환 형식도 구현에서 dict로 바뀌었다.
- **Invictus overlap 932건.** 데이터를 근거로 preparation으로 처리하기로 했다(`docs/labels.md`). 사람이 이벤트를 하나씩 확인한 것이 아니고, 확인용 표본 40행(`answers/invictus-overlap-sample.csv`)은 아직 사용자가 보지 않았다.
- **GitHub API 한도.** 데이터 담당이 41회 썼다. 다시 받아야 하면 `python -m cth.fetch`가 약 20회를 쓰므로 한도 리셋(이 세션에서는 17:27 +0900) 뒤에 한다.
- **부수 효과.** `~/.claude/projects/C--cth-run-work-p-w/`에 빈 폴더가 생겼다(세션 파일 없음). `C:\cth-run\mcphome`, `C:\cth-run\projects-before.txt`도 실행 보조 파일이다.
- **환경 변수.** 부모 Claude Code 세션의 `CLAUDE*` 변수 13개가 자식에게 넘어간다. 러너의 `clean_env`가 제거하도록 만들어 두었고 테스트로 확인했지만, 제거하지 않았을 때 실제 영향은 시험하지 않았다.
- **구독 사용량.** 프로브가 끝난 시점의 5시간 창 사용률은 약 0.1이었다. 그 이후는 확인하지 않았다.

## 위치와 실행법

- 하네스: `C:\Users\yemoy\OneDrive\Desktop\보안프로젝트\cloudtrail-harness`. 실행 루트(저장소 밖): `C:\cth-run`(venv, 도구, STIX 사본, 카나리아 작업 폴더).
- Python: `C:/cth-run/venv/Scripts/python.exe -I -X utf8 -m pytest -q`. CLI: `C:/cth-run/tools/node_modules/@anthropic-ai/claude-code-win32-x64/claude.exe`(2.1.316).
- 계획: `docs/superpowers/plans/2026-11-02-cloudtrail-harness-phase1.md`(맨 위 "실행 방식" 절 포함). 상황 설명(비전공자용): `docs/phase1-status-explained.md`. 서브에이전트 공통 지침 파일은 세션 임시 폴더에 있어서 다음 세션에서는 계획서와 이 문서를 기준으로 삼는다.
- 실행 중인 서브에이전트는 없다(Task 8 담당은 내가 중단시켰다).
