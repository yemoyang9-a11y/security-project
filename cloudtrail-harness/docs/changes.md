# 변경 기록 (동결 절차용)

사전 등록 12절에 따라, 공통 계약이나 규칙, 검사 코드를 바꿀 때마다 날짜, 대상, 실패 범주, 영향 범위를 적는다. 특정 케이스나 eventName을 겨냥한 수정은 하지 않는다. 공통 계약 수정은 개발용에서 최대 2회(기술적 수정은 제외하고, 그 사실을 아래에 적는다).

| # | 날짜 | 대상 | 실패 범주 | 영향 | 내용 |
|---|---|---|---|---|---|
| 1 | 2026-11-03 | 공통 계약: `arms/common/schema.common.json`, `schema.rules.json` | 기술적 오류(형식 선언) | 7개 LLM 실험군 모두 같음. 모델 호출 전에 실패해 비용 0 | `--json-schema`가 스키마의 `$schema`(Draft 2020-12)를 "no schema with key or ref"로 거부했다. 두 스키마에서 `$schema` 줄을 지웠다. 스키마의 구조와 필드는 바꾸지 않았다. 개발용 실행 전이라 공통 계약 수정 횟수(최대 2회)에 세지 않는다. 근거: `docs/arms.md` 시험 실행 |
| 2 | 2026-11-03 | 검사 코드: `src/cth/metrics.py` `is_empty_tool_result` | 정의 확정 | 도구 있는 줄의 "빈 도구 응답 뒤 benign 비율"만 | 실제 서버의 빈 응답 모양(ATT&CK `[]`, `Technique not found`, `Group not found`, NVD `No CVEs returned`, `not found in NVD`)을 인식하도록 했다. 개발용 실행 전. 사전 등록 개정 1 |
