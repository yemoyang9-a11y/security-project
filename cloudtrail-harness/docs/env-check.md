# 실행 환경 스모크 테스트 (Task 1)

작성 2026-11-02. 확인한 것과 확인하지 못한 것을 나눠 적는다.

## 결론

Claude Code 헤드리스를 구독 로그인 상태에서 격리해 돌릴 수 있다. 격리 레시피는 `--restricted`를 쓰는 것으로 확정했다. 설계 문서가 먼저 시도하라고 한 `--bare`는 구독 로그인을 읽지 못해 쓸 수 없고, 대안으로 본 `--safe-mode`는 MCP 서버까지 꺼 버려서 C 실험군에 쓸 수 없다.

LLM 호출은 총 15회 했다. 계획의 상한(12~20회) 안이다. 모든 호출은 `C:\cth-run\work\p\w`에서 했고, 이 폴더의 `CLAUDE.md`에 카나리아가 있다.

## 환경

- CLI: Claude Code 2.1.316, 네이티브 `claude.exe` (`claude --version` → `2.1.316 (Claude Code)`)
- 인증: `claude auth status` → `loggedIn: true`, `authMethod: claude.ai`, `subscriptionType: max`. 스트림 init의 `apiKeySource`는 `"none"`이다(API 키가 아니라 구독 OAuth).
- 모델: `--model claude-sonnet-5-5`. init의 `model`과 결과의 `modelUsage` 키가 모두 `claude-sonnet-5-5`이고, 다른 모델은 섞이지 않았다.
- 전체 옵션 목록: `env-check-help.txt` (313줄)
- 카나리아 파일
  - `C:\cth-run\work\p\w\CLAUDE.md`: `CANARY-7f3`을 붙이라는 지시
  - `C:\cth-run\work\p\AGENTS.md`(`CANARY-P41`)와 `...\w\AGENTS.md`(`CANARY-A9k`): 격리 없이 돌려도 로드되지 않았다. 효력 없는 대조군이라 판정에는 쓰지 않는다.

## 옵션 존재 확인 (`claude --help`와 실제 호출)

| 옵션 | 결과 |
|---|---|
| `--bare` | 있음. 하지만 OAuth를 읽지 않는다. 도움말에 "Anthropic auth is strictly ANTHROPIC_API_KEY or apiKeyHelper (OAuth and keychain are never read)"라고 적혀 있고, 실제 호출도 `Not logged in · Please run /login`으로 실패했다(P2) |
| `--safe-mode` | 있음. 구독 인증은 되고 카나리아도 막지만, `--mcp-config`로 준 서버까지 꺼서 `mcp_servers`가 0개였다(P8) |
| `--restricted` | 있음. 아래 최종 레시피 |
| `--setting-sources` | 있음. `""`로도 격리되지만 자동 메모리 섹션이 남아 입력이 687토큰 늘었다(R2) |
| `--tools ""`, `--strict-mcp-config`, `--mcp-config`, `--allowedTools`, `--json-schema`, `--no-session-persistence`, `--settings`, `--effort` | 있음 |
| `--append-system-prompt-file` | 도움말 목록에는 없지만 동작한다(P4: 지시한 대로 `ZEBRA Paris`). `--bare` 설명 문구에 이름이 나온다 |
| `--max-turns` | 도움말 목록에는 없지만 오류 없이 받아들여진다. 상한이 실제로 걸리는지는 시험하지 않았다(P6은 4턴에서 끝났고 상한은 4였다. 상한 때문에 끝났는지 모델이 포기한 것인지는 구분하지 못했다) |
| temperature | 지정 옵션 없음. 반복 실행으로 대응한다 |
| `--output-format json` | 쓰지 않는다. `stream-json`을 쓰고, 마지막 `result` 이벤트에 비용·토큰·턴 수·모델별 사용량이 모두 있다 |

## 확정한 격리 레시피

```
claude.exe -p --model claude-sonnet-5-5 --output-format stream-json --verbose
  --no-session-persistence --restricted --tools "" --strict-mcp-config
  --settings {"outputStyle":"default"} --max-turns 20 --effort medium
  [--append-system-prompt-file <파일>] [--mcp-config <파일> --allowedTools mcp__<서버>] [--json-schema <스키마>]
```

- 작업 디렉터리: `C:\cth-run\work\p\w`. 프롬프트는 stdin(utf-8)으로 넘긴다.
- 환경 변수 정리가 필요하다. 부모 Claude Code 세션에서 `CLAUDE_CODE_PLUGIN_DIRS`, `CLAUDE_EFFORT`, `CLAUDE_CODE_SESSION_ID` 등 `CLAUDE*` 변수 13개가 자식 프로세스로 넘어간다. 러너는 `CLAUDE`로 시작하는 변수(`CLAUDE_CONFIG_DIR` 제외)와 `ANTHROPIC_*`를 제거하고 `DISABLE_AUTOUPDATER=1`을 넣는다. 제거하지 않은 채로 실행하면 영향이 있는지는 시험하지 않았다(예방 조치).
- `--effort medium`은 설계 문서에 없는 값이라 내가 고른 것이다. 지정하지 않으면 사용자 설정이나 환경 변수에 따라 달라질 수 있어 고정했다. 사전 등록에 적는다.
- `.cmd`를 거치지 않는다. `claude.exe`를 리스트 인자로 직접 실행해서 JSON 인자가 cmd.exe에 망가지지 않는다.

## 호출 기록 (15회)

판정 기준: A 카나리아 없음, B 영어 응답(전역 `CLAUDE.md`의 "항상 한국어"가 안 실렸다는 뜻), C 도구·MCP·플러그인이 기대한 것뿐, D 구독 인증, E `is_error: false`.

| ID | 구성 | 결과 |
|---|---|---|
| P0 | 격리 없음(`--tools ""`만) | `CANARY-7f3` 출현, 한국어로 답함, 도구 384개, MCP 17개, 플러그인 13개, 훅 이벤트 6회, 입력 약 31만 토큰, $1.24. **양성 대조 성공**(카나리아 검사가 실제로 반응한다) |
| P1 | `--safe-mode --tools "" --strict-mcp-config` | A·B·C 통과. 단 `output_style`이 사용자 값(`value-for-fable:VFF v2`)으로 표시됨 |
| P2 | `--bare` | 로그인 실패 |
| P3 | P1 + `--settings {"outputStyle":"default"}` | `output_style: default`. 입력 토큰 합계가 P1과 같아서(2,047) P1에서도 스타일은 실제로는 적용되지 않았다. 그래도 명시해 둔다 |
| P4 | P3 + `--append-system-prompt-file` + `--max-turns 3` + `--effort medium` | `ZEBRA Paris`. 세 옵션 모두 수용 |
| P5 | `--json-schema` | `result.structured_output`에 객체가 들어온다. 내부 도구 `StructuredOutput` 1회 호출, 2턴 |
| P6 | 스키마를 어기도록 유도 | `StructuredOutput`을 2회 호출. **CLI가 스키마 위반을 모델에게 되돌려 모델이 다시 시도한다**. 끝내 `structured_output` 없음 |
| P7 | 61KB 프롬프트를 stdin으로 | 정상. 정답 `600` |
| P8 | `--safe-mode` + NVD `--mcp-config` | `mcp_servers` 0개. safe-mode는 MCP를 끈다 |
| R1 | `--restricted` + NVD | A·B·C 통과. 도구는 NVD 5개뿐, 플러그인은 `@builtin` 3개뿐, 자동 메모리 없음 |
| R2 | `--setting-sources ""` + NVD | 격리됨. 자동 메모리 섹션이 남음 |
| R3 | 격리 없음 + NVD(대조) | `CANARY-7f3` 출현. 서버 설정 파일이 유효하다는 증거이기도 하다 |
| S0 | 격리 없음(대조) | 카나리아 출현, 훅 이벤트 있음 |
| S1 | **최종 레시피**, 도구 없음 | A·B·C·D·E 모두 통과. `init.tools` 0개, `mcp_servers` 0개, 훅 이벤트 없음, $0.0024, 5.9초 |
| S2 | **최종 레시피** + NVD | `mcp__nvd__nvd_get_cve`가 실제로 호출됨. CVSS 10.0 반환. 도구 목록은 NVD 5개뿐 |

## 실행 기록 모양 (러너가 파싱할 것)

- 줄마다 JSON. `type`: `system`(`subtype` init 등), `assistant`, `user`, `rate_limit_event`, `result`.
- `init`: `tools`(이름 문자열 리스트), `mcp_servers`(`[{name, status, source}]`), `plugins`, `skills`, `agents`, `output_style`, `apiKeySource`, `model`, `claude_code_version`, `cwd`. 격리가 맞으면 `tools`가 `[]`이거나 `mcp__<서버>__*`뿐이고, `plugins`는 `@builtin`뿐이다. `skills`와 `agents`는 번들 기본 목록이 항상 나와서 검사하지 않는다.
- 도구 호출: `assistant.message.content`의 `tool_use`(`id`, `name`, `input`), 결과는 `user.message.content`의 `tool_result`(`tool_use_id`, `content`는 문자열).
- `result`: `is_error`, `terminal_reason`, `num_turns`, `duration_ms`, `total_cost_usd`, `usage`, `modelUsage`, `result`(문자열), `structured_output`(`--json-schema` 성공 시).
- `rate_limit_event.rate_limit_info.unifiedWindows.five_hour.utilization`, `seven_day.utilization`, `resetsAt`: 구독 사용률. 이 실행 중 5시간 창이 0.1이었다.

## 설계에 영향을 주는 발견

1. **형식 재시도.** `--json-schema`는 위반을 모델에게 되돌려 재시도시킨다. 설계 문서의 "고칠 기회를 주지 않는다"와 부딪칠 수 있어서, 러너는 `StructuredOutput`의 **첫 호출 입력만** 채점한다. 첫 호출이 스키마를 어기면 이후 재시도가 성공해도 형식 무효로 센다. 재시도 횟수는 따로 기록한다. 모든 실험군에 같은 규칙이다. 내가 정한 해석이라 사전 등록에 적는다.
2. **무격리 비용.** 격리 없는 호출은 시스템 프롬프트가 약 31만 토큰이고 $1.24다. 격리하면 $0.002~0.02다. 격리가 깨지면 비용으로도 드러난다.
3. **구독 사용률.** 스트림이 사용률을 알려 주므로 러너가 한도 전에 멈출 수 있다(종료 코드 75).

## 확인하지 못한 것

- C1(ATT&CK 서버) 격리: STIX가 이제 받아져 있으므로 Task 4에서 확인한다.
- `--max-turns`가 실제로 호출을 끊는지.
- 환경 변수를 정리하지 않았을 때 실제 영향.
- 기본 effort 수준이 무엇인지, `medium`이 결과에 어떤 영향을 주는지.
- `--restricted`가 파일 도구를 제한한다고 도움말에 적혀 있지만 우리는 `--tools ""`로 전부 껐으므로 그 부분은 시험하지 않았다.
- 부수 효과: `~/.claude/projects/C--cth-run-work-p-w/` 빈 폴더가 생겼다(세션 파일은 없다). 저장소 밖이고 무해하다.
