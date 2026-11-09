# 도구 스모크 테스트 (Task 4)

작성 2026-11-03. 직접 실행해서 본 것과 문서나 추측으로만 아는 것을 나눠 적는다.

## rsigma 0.25.0

- 설치: GitHub 릴리스 `rsigma-x86_64-pc-windows-msvc.zip`, `SHA256SUMS`와 일치(`install-log.md`).
- 규칙: SigmaHQ `05d1031f537e830b76da53bae2400c5814c89165`의 `rules/cloud/aws/cloudtrail/` 58개. 전부 적재됐고 오류가 없었다.
- 알려진 이벤트 하나로 규칙 하나: Stratus `StopLogging` 이벤트 1건 + `aws_cloudtrail_disable_logging.yml` → 1건 매치. 태그는 `attack.defense-impairment`, `attack.t1685.002`(v19 표기)다.
- 래퍼: `{"Records":[...]}` 파일은 `--jq '.Records[]'` 없이는 0건이고 있으면 1건이다. 우리는 NDJSON으로 넣는다.
- 중첩 필드: `userIdentity.sessionContext.sessionIssuer.type` 같은 점 표기 필드가 매치 조건으로 동작했다(`AWS STS AssumeRole Misuse`의 `matched_fields`).
- 규칙 58개를 Stratus 311건에 돌린 결과: 81건 매치, 서로 다른 이벤트 81건, 규칙 10종. 69건이 `level: low`인 `AWS STS AssumeRole Misuse` 하나다. `level` 분포는 low 70 / medium 7 / high 4.
- 출력: stdout에 매치당 JSON 한 줄(`rule_title`, `rule_id`, `level`, `tags`, `matched_selections`, `matched_fields`). 이벤트 식별자는 없으므로 `--include-event`로 이벤트 원문을 받는다. 통계(`Loaded 58 rules`, `Processed N events, M matches.`)는 stderr다. 샘플: `tests/fixtures/rsigma-output-sample.txt`, `rsigma-stderr-sample.txt`.
- 확인하지 않은 것: `--logsource-routing`(쓰지 않음), 파이프라인(쓰지 않음), 대용량 처리 속도.

## ATT&CK MCP: mitre-attack-mcp 1.0.1

- 처음에는 시작되지 않았다: `better-sqlite3@11.10.0`에 Node 24용 바이너리가 없었다. `overrides`로 `12.1.0`을 고정하고 그 패키지의 설치 스크립트만 실행했다. 바이너리 sha256 `855d355bdbfd52c5508942fb98fcfe1d4f999136496a3fb060069f4aa79596e5`. 자세한 경위는 `lessons.md`.
- 실행: `node dist/index.js`, 환경 변수 `CUSTOM_ATTACK_PATH=C:/cth-run/stix/enterprise-attack-18.1.json`, `ATTACK_DOMAIN=enterprise-attack`. 서버가 캐시 DB를 `os.homedir()/.cache/mitre-attack-mcp/`에 쓰므로 `USERPROFILE`/`HOME`을 `C:\cth-run\mcphome`으로 돌렸다. 확인: 사용자 홈에는 캐시가 생기지 않았다(내가 실패한 첫 실행이 만든 빈 폴더 하나는 지웠다).
- 도구 29개. digest `3886fa167fda4b8e136dad51f778af044e4862df33cc3d26734a7fa1cf810568`(이름, 설명 원문, 입력 스키마 전체의 정렬된 해시). 원문은 `arms/_tools/attack.tools.json`. 서버 시작과 목록 조회에 약 1.4초.
- **버전 고정 확인:** `get_technique T1562.008` 성공. v19에만 있는 `T1685.002`는 `Technique not found: T1685.002`다. 존재하지 않는 `T9999`도 같은 문구.
- 빈 응답 모양(prereg 11절): 검색·목록이 비면 본문이 `[]`, 못 찾으면 `Technique not found: …` / `Group not found: …`. 모두 `isError` 없이 정상 응답으로 온다.
- 서버 버그 하나: 하이픈이 든 검색어(`qzxwvbnm-no-such-technique-12345`)는 `Error: no such column: no`를 낸다(검색 쿼리를 SQL에 그대로 쓰는 것으로 보인다). 빈 응답이 아니라 도구 오류로 센다.
- 캐시 DB 파일(`attack.sqlite`)을 모든 호출이 공유한다. 2026-11-06에 서버 4개를 같은 DB로 동시에 띄워 도구 목록 29개와 `get_technique` 호출이 모두 성공했고 DB 수정 시각은 그대로였다(읽기 전용으로 보임). 러너 여러 개는 서로 다른 케이스를 맡게 해 돌릴 수 있다.
- 확인하지 않은 것: 도구 29개 전부의 동작(`get_technique`, `search_techniques`, `get_group`, `list_techniques_by_tactic`만 호출), 설명 문구가 모델의 도구 선택에 미치는 영향.

## CVE MCP: @cyanheads/nist-nvd-mcp-server 0.4.0

- 실행: `node dist/index.js`, `MCP_TRANSPORT_TYPE=stdio`, `MCP_LOG_LEVEL=warn`. API 키 없음.
- 도구 5개. digest `9bf533edf1b14d2f18fd4a9b3232359bee43aaa9bcfa5a043ae696bd346f7657`. 원문 `arms/_tools/nvd.tools.json`.
- `nvd_get_cve`(`CVE-2021-44228`)가 성공했다(Claude를 통해서도 호출됨, CVSS v3 10.0).
- 빈 검색: 본문이 `No CVEs returned.`이고 `structuredContent`가 `{"cves": [], "totalCount": 0, ...}`다. `isError`는 없다.
- 없는 CVE 조회(`CVE-1999-0000`): `isError: true`, 본문이 `Error: CVE … not found in NVD.`, `reason: cve_not_found`.
- 입력 이름을 내가 잘못 추측했을 때(`keywordSearch`, `resultsPerPage`) 서버가 `Unrecognized key`와 "이 도구가 받는 키 목록"을 돌려줬다(`keyword`, `limit` 등이 맞다). 모델도 이런 오류를 겪을 수 있다.
- 속도 제한: README에 키가 없으면 30초에 5회, 키가 있으면 50회라고 적혀 있다. 키 없이는 부하 시험을 하지 않았고 호출 간격을 7초로 두고 시험했다.
- **API 키(2026-11-05, 사용자 결정):** 무료 키를 발급받아 쓴다. 발급 경로: NVD 요청 페이지(Cloudflare가 `curl`을 막아 사용자 Chrome으로 진행) → 조직명·이메일·조직 유형(`Personal Use / Not Listed`) 입력과 이용약관 동의 → 이메일의 활성화 UUID를 확인 페이지에 입력 → 키 표시. 키는 저장소 밖 `C:\cth-run\secrets\nvd_api_key.txt`(현재 사용자만 읽기)에 있고 저장소에는 없다. 확인: (1) NVD API에 유효한 키로 HTTP 200, 틀린 키로 HTTP 404 `Invalid apiKey.`. (2) 키를 넣은 서버가 서로 다른 CVE 12건을 52초에 오류 없이 처리. (3) Claude Code가 `--mcp-config`의 `${NVD_API_KEY}`를 풀어서 서버가 36자 UUID 모양의 값을 받았다(길이만 보고하는 임시 서버, LLM 호출 1회). 이용약관은 이 API를 쓰는 서비스에 "This product uses the NVD API but is not endorsed or certified by the NVD." 고지를 표시해 달라고 요청하고 키를 요청자 외에게 공유하지 말라고 한다(README에 고지 반영).

## Claude를 통한 MCP 격리 (C1, C2)

`env-check.md`의 레시피 + `arms/mcp/c1.json`, `c2.json`으로 시험 실행(2026-11-03, 7개 실험군 각 1회). `init` 이벤트:

| 실험군 | `tools` | `mcp_servers` |
|---|---|---|
| C1, R+C1 | ATT&CK 29개 + `StructuredOutput` | `attack` connected |
| C2, R+C2 | ATT&CK 29개 + NVD 5개 + `StructuredOutput` | `attack`, `nvd` connected |

다른 도구, 다른 서버, 사용자 플러그인은 없었다. 이 시험 케이스에서 모델은 MCP 도구를 한 번도 호출하지 않았다(도구 호출 0건). 도구를 쓸지는 모델이 정한다.
