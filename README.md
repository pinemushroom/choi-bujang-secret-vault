# BYTE BACK 방어전 — 10단계: 백업에서 자료실을 되살립니다

이 저장소는 1~9단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 권한 회수·기기 등록 판정(`device_registered`)·복합 이상 접속 추가 확인(`step_up_required`)·자료 구역 분리(`resource_zone_policy`)·조회 폭주 탐지(`burst_read`) 위에, 10단계 사전 백업 검증과 시험 계정 B 가상 메모 단건 복원 경로(`POST /api/restore`)를 추가한 작업본입니다.

## 10단계 복원 대상 및 경로 안내

- **안전 정책 사본 및 확인용 해시:**
  - 검증된 안전 정책 사본: `recovery/safe-policy.snapshot.json` (`safe-policy-v1-step9`)
  - 확인용 SHA-256 해시: `recovery/safe-policy.sha256` (사본이 없거나 해시가 불일치하면 즉시 중단하며 정책 규칙은 변경하지 않음)
- **시험 계정 B 가상 메모 단건 복원 정보:**
  - **대상 계정:** 시험 계정 B (`account_b`)
  - **복원 대상 가상 메모 ID:** `b0000000-0000-4000-8000-000000000002`
  - **비공개 가상 메모 사본:** `recovery/private-memos-backup.json` (`private-virtual-backup-v1`)
  - **서비스 및 복원 경로:** 학생 자료실 서버 API (`vault` / Vercel 서버 함수) — **`POST /api/restore`** (`api/restore.js`, `aleph.config.json`의 `restoreRoute`)
  - **검증 항목:** ID(`b0000000-0000-4000-8000-000000000002`)·소유자(`account_b`)·내용 SHA-256 해시 일치 확인 후 해당 한 건만 복원하며, 다른 메모·규칙·`recovery/audit-log.jsonl` 감사 기록은 보존합니다.

## 복구 순서 (사본 재검증 · 중단 분기 · 지정 메모 한 건 미리보기 · 단건 복원 및 보존 · 재실행)

1. **복원 전 안전 정책 사본 다시 읽기 및 해시·버전 검증:**
   - 복원을 실행하기 전에 검증된 안전 정책 사본(`recovery/safe-policy.snapshot.json`)과 확인용 해시 파일(`recovery/safe-policy.sha256`)을 다시 읽어 정책 버전(`safe-policy-v1-step9`)과 SHA-256 해시 일치 여부를 검증합니다.
   - **중단 분기 (사본 부재 또는 검증 실패 시 복원하지 않음):** 안전 정책 사본 파일(`recovery/safe-policy.snapshot.json`)이나 해시 파일(`recovery/safe-policy.sha256`)이 **없거나**, 다시 계산한 해시·버전 검증에 **실패하면 복원을 즉시 멈추고(중단하고) 복원하지 않습니다.** 실제 운영 정책(`src/decider.mjs`, `aleph.config.json`)은 건드리지 않습니다.
2. **복원할 버전과 지정 메모 한 건 미리보기 (실행 전 확인):**
   - 사본 해시와 버전 검증을 통과하면 실제 복원을 반영하기 전에 백업 버전(`private-virtual-backup-v1` / `safe-policy-v1-step9`)과 복원 대상인 시험 계정 B(`account_b`)의 가상 메모 **한 건**(`b0000000-0000-4000-8000-000000000002`, 내용 SHA-256 해시 대조 대상)만 바뀔 항목으로 먼저 출력해 확인합니다.
   - 정책 규칙 변경(`resource_zone_policy.memo_item` 등 모든 접근·서비스 규칙)은 복원 범위와 미리보기에서 제외합니다.
3. **지정 메모 한 건 복원 및 다른 메모·규칙·감사 기록 보존 실행:**
   - **복원 범위 (지정 메모 한 건만 복원):** 비공개 가상 메모 사본(`recovery/private-memos-backup.json`)에서 시험 계정 B(`account_b`)의 지정 가상 메모 **한 건**(`b0000000-0000-4000-8000-000000000002`)만 ID·소유자·내용 SHA-256 해시를 대조해 `POST /api/restore`로 복원합니다. `resource_zone_policy.memo_item` 규칙 변경은 복원 범위에서 제외합니다.
   - **보존 대상 (변경·삭제 금지):** 지정 메모 한 건 밖의 **다른 모든 메모, 모든 서비스·접근 규칙(`resource_zone_policy.memo_item` 포함), 그리고 감사 기록(`recovery/audit-log.jsonl`)은 수정하거나 삭제하지 않고 그대로 보존**합니다.
4. **복구 뒤 1~9단계 정상·금지 요청 재실행 순서:**
   1. **의존성 설치 (1단계 기준):** `npm install`
   2. **사본 검증·단건 복원·감사 이력 보존 확인 (10단계):** `node scripts/recovery-tool.mjs`
   3. **판정기 기기·구역·추가 확인 정상/거부 요청 재실행 (6~8단계):** `npm run decider:test` 및 `npm run fixture:7`
   4. **조회 폭주 탐지기 정상/의심 사건 재실행 (9단계):** `npm run detect:test`
   5. **실배포 공개 키 제거·정적 `/data.json` 차단·무로그인/위조 토큰 거부·원본 DB API 차단·판정기/탐지기/복원 자기 점검 (1~10단계):** `npm run bundle`
   6. **미실행 항목 안내:** 실제 운영 심판/엔진의 라이브 계정 A·B 토큰을 사용한 배포 엔드포인트 왕복 시험 및 반 엔진 실시간 회수 집행은 로컬 환경에 운영 비밀 토큰이 없으므로 **미실행** 상태로 유지합니다.
