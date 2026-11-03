# cloudtrail-harness

CloudTrail 공개 로그로 만든 같은 케이스를 8개 실험군(Sigma, 정적 참조, LLM 단독, 규칙, ATT&CK·CVE MCP 조합)에 넣고 같은 채점으로 비교하는 실험 장비다. 지금은 1단계(공개 로그만 사용, 공격 실행 없음, AWS 계정 없음)를 만드는 중이다.

- 설계: `../docs/superpowers/specs/2026-11-02-cloudtrail-agent-harness-experiment-design.md`
- 구현 계획: `../docs/superpowers/plans/2026-11-02-cloudtrail-harness-phase1.md`
- 라이선스: Apache-2.0 (`LICENSE`). Elastic에서 만든 데이터에는 Elastic License 2.0이 따로 적용된다.
