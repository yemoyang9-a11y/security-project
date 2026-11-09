# cloudtrail-harness

CloudTrail 공개 로그로 만든 같은 케이스를 8개 실험군(Sigma, 정적 참조, LLM 단독, 규칙, ATT&CK·CVE MCP 조합)에 넣고 같은 채점으로 비교하는 실험 장비다. 지금은 1단계(공개 로그만 사용, 공격 실행 없음, AWS 계정 없음)를 만드는 중이다.

- 설계: `../docs/superpowers/specs/2026-11-02-cloudtrail-agent-harness-experiment-design.md`
- 구현 계획: `../docs/superpowers/plans/2026-11-02-cloudtrail-harness-phase1.md`
- 현재 상태: 1단계 준비 완료, 본 실행 대기(`docs/readiness.md`). 이어받는 사람은 `docs/handoff.md`부터 읽는다. 봉인된 `cases/test/`는 열지 않는다.
- 라이선스: Apache-2.0 (`LICENSE`). Elastic에서 만든 데이터에는 Elastic License 2.0이 따로 적용된다.

## 출처 표시

This product uses the NVD API but is not endorsed or certified by the NVD.

ATT&CK는 MITRE의 등록 상표이고 데이터는 MITRE ATT&CK(attack-stix-data, v18.1)를 쓴다. 정상 이벤트는 Panther(Apache-2.0)와 Elastic(Elastic License 2.0)이 공개한 테스트 픽스처에서, 공격 이벤트는 Stratus Red Team(Apache-2.0)의 공개 detonation 로그에서 만들었다.
