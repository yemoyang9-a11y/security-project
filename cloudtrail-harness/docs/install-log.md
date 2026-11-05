# 설치 기록

작성 2026-11-02. 모두 사용자가 승인한 목록(D5)이고 버전을 고정했다. 사용자 전역 위치(`~/.claude`, 전역 npm, 전역 Python)에는 아무것도 설치하지 않았다.

| 대상 | 버전 | 위치 | 확인 |
|---|---|---|---|
| Python venv | 3.12.14 (uv 관리 사본) | `C:\cth-run\venv` | `python -I -c "import cth, sklearn, jsonschema, yaml"` 성공 |
| pytest / jsonschema / scikit-learn / PyYAML | 9.2.0 / 4.26.0 / 1.9.1 / 6.0.3 | 같음 | `uv.lock`에 고정 (numpy 2.5.4, scipy 1.18.1 포함) |
| Claude Code CLI | 2.1.316 (네이티브 `claude.exe`) | `C:\cth-run\tools\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe` | `--version` → `2.1.316 (Claude Code)` |
| mitre-attack-mcp | 1.0.1 (Apache-2.0) | `C:\cth-run\tools\node_modules\mitre-attack-mcp` | 설치만 확인. 동작 확인은 `tool-check.md` |
| @cyanheads/nist-nvd-mcp-server | 0.4.0 (Apache-2.0) | `C:\cth-run\tools\node_modules\@cyanheads\nist-nvd-mcp-server` | `env-check.md`에서 MCP 호출 성공 |
| rsigma | 0.25.0 | `C:\cth-run\tools\rsigma\rsigma.exe` | `--version` → `rsigma 0.25.0` |
| better-sqlite3 (mitre-attack-mcp의 의존) | 12.1.0 (`overrides`로 고정, 원래는 11.10.0) | `C:\cth-run\tools\node_modules\better-sqlite3` | 설치 스크립트(`npm rebuild better-sqlite3`)만 실행. `build\Release\better_sqlite3.node` sha256 `855d355bdbfd52c5508942fb98fcfe1d4f999136496a3fb060069f4aa79596e5`. 서버가 도구 29개를 돌려주고 v18.1 STIX를 읽음 |

## 계획과 다르게 된 것

- 계획 머리말은 Python 3.14라고 적었지만 uv가 3.12.14를 골랐다. `requires-python >= 3.12`를 만족하고 모든 패키지가 설치돼 동작하므로 그대로 둔다.
- 계획은 CLI를 `.bin/claude.cmd`로 적었지만 이 버전은 네이티브 exe다. `.cmd`를 거치면 cmd.exe가 JSON 인자를 망가뜨릴 수 있어서 exe를 직접 부른다. `paths.CLI`를 그렇게 고쳤다.
- npm은 `--ignore-scripts`로 설치했다(설치 스크립트 미실행). 플랫폼 패키지(`claude-code-win32-x64`)는 선택 의존성이라 스크립트 없이도 설치됐다.
- 예외 하나(사용자 승인, 2026-11-02): `mitre-attack-mcp@1.0.1`이 쓰는 `better-sqlite3@11.10.0`은 Node 24(ABI 137)용 사전 빌드 바이너리가 GitHub 릴리스에 없고(HTTP 404) 이 컴퓨터에 C++ 컴파일러도 없다. 바이너리가 있는 가장 낮은 버전 12.1.0을 `tools/package.json`의 `overrides`로 고정하고 그 한 패키지의 설치 스크립트만 실행했다. `npm rebuild`가 "설치 스크립트가 있는 패키지 2개가 허용 목록에 없다"는 경고를 냈는데 나머지 1개는 확인하지 않았다.

## 해시

| 파일 | sha256 |
|---|---|
| claude.exe | `e896a9d8da519353a49bf69ca4a695ba7e09067752687c675b3969041e632d52` |
| rsigma.exe | `c43725d867e81df7a6daf195e2be45f42132f7f31841b4c9223727e979efdd7f` |
| rsigma zip (릴리스 `SHA256SUMS`와 일치 확인) | `aa9d21945f6d11170dd53c69a63bb02fb5c9669cde1f5fc09358e908dd7d8576` |
| tools/package.json | `502dcf44f0042c9be3284c9e5498bb21265b1120d64673bbaabe69cab3775aca` |
| tools/package-lock.json | `b33583a710a555387de38f119272bf0ad5da2ff8447b9ac841c095024964be64` |
| uv.lock | `442e4aec2c6c4e1b2495ef528301b9ce8d3b3624e21eb7c58c3ebf90f6b42713` |
| pyproject.toml | `38578fe265d4c64d4c8adc907442b31ca25ef77c26dac66f82bd1270a48297d7` |
