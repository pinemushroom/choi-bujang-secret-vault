# BYTE BACK 방어전 — 11단계: 나만의 접속 앱을 완성합니다

이 저장소는 1~10단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 권한 회수·기기 등록 판정(`device_registered`)·복합 이상 접속 추가 확인(`step_up_required`)·자료 구역 분리(`resource_zone_policy`)·조회 폭주 탐지(`burst_read`)·사전 백업 검증 및 단건 복원(`POST /api/restore`) 위에, 11단계 설치형 웹앱 설정(`manifest.webmanifest`)과 서버·판정기 기반 기기 승인 화면(`POST /api/device`)을 추가한 작업본입니다.

## 11단계 접속 앱 및 기기 승인 구조

- **설치형 웹앱 설정 (`public/manifest.webmanifest`, `public/icon.svg`, `public/index.html`):**
  - 앱 이름(`BYTE BACK 나만의 자료실`), `start_url`, `display: standalone`, 오프라인 안내 및 실시간 네트워크 상태 표시를 포함합니다.
  - 웹앱 설치 표시만으로는 기기 확인이 완료되지 않으며, 별도의 외부 접속 프로그램을 만들거나 설치하지 않습니다.
- **서버 · 판정기 기반 기기 승인 흐름 (`api/device.js` + `src/decider.mjs`):**
  - **브라우저 저장소 미사용:** 기기 개인키와 인증 토큰은 `localStorage`·`sessionStorage`·쿠키에 저장하지 않고 활성 탭의 메모리에서만 유지합니다.
  - **승인 전 보호 자료 비표시:** 로그인 직후에도 서버와 판정기(`src/decider.mjs`)가 `device_not_registered`(`deny`)를 반환하는 동안에는 보호 자료 영역을 숨기고 메모를 조회·표시하지 않습니다.
  - **서버 등록 및 판정기 확인 후 열람:** 사용자가 **「서버에 기기 승인 요청」**(`POST /api/device`)을 실행해 서버에 공개 기기 ID(16자리 16진수)가 등록되고 `src/decider.mjs`의 `decide()`가 `allow`를 반환한 뒤에만 기존 자료실 화면과 `/api/memos` 목록을 엽니다.

## 10단계 복구 순서 (보존)

1. **복원 전 안전 정책 사본 다시 읽기 및 해시·버전 검증:**
   - 복원을 실행하기 전에 검증된 안전 정책 사본(`recovery/safe-policy.snapshot.json`)과 확인용 해시 파일(`recovery/safe-policy.sha256`)을 다시 읽어 정책 버전(`safe-policy-v1-step9`)과 SHA-256 해시 일치 여부를 검증합니다.
   - **중단 분기 (사본 부재 또는 검증 실패 시 복원하지 않음):** 안전 정책 사본 파일(`recovery/safe-policy.snapshot.json`)이나 해시 파일(`recovery/safe-policy.sha256`)이 **없거나**, 다시 계산한 해시·버전 검증에 **실패하면 복원을 즉시 멈추고(중단하고) 복원하지 않습니다.** 실제 운영 정책(`src/decider.mjs`, `aleph.config.json`)은 건드리지 않습니다.
2. **복원할 버전과 지정 메모 한 건 미리보기 (실행 전 확인):**
   - 사본 해시와 버전 검증을 통과하면 실제 복원을 반영하기 전에 백업 버전(`private-virtual-backup-v1` / `safe-policy-v1-step9`)과 복원 대상인 시험 계정 B(`account_b`)의 가상 메모 **한 건**(`b0000000-0000-4000-8000-000000000002`, 내용 SHA-256 해시 대조 대상)만 바뀔 항목으로 먼저 출력해 확인합니다.
   - 정책 규칙 변경(`resource_zone_policy.memo_item` 등 모든 접근·서비스 규칙)은 복원 범위와 미리보기에서 제외합니다.
3. **지정 메모 한 건 복원 및 다른 메모·규칙·감사 기록 보존 실행:**
   - **복원 범위 (지정 메모 한 건만 복원):** 비공개 가상 메모 사본(`recovery/private-memos-backup.json`)에서 시험 계정 B(`account_b`)의 지정 가상 메모 **한 건**(`b0000000-0000-4000-8000-000000000002`)만 ID·소유자·내용 SHA-256 해시를 대조해 `POST /api/restore`로 복원합니다. `resource_zone_policy.memo_item` 규칙 변경은 복원 범위에서 제외합니다.
   - **보존 대상 (변경·삭제 금지):** 지정 메모 한 건 밖의 **다른 모든 메모, 모든 서비스·접근 규칙(`resource_zone_policy.memo_item` 포함), 그리고 감사 기록(`recovery/audit-log.jsonl`)은 수정하거나 삭제하지 않고 그대로 보존**합니다.

## 다시 실행하는 방법 (1~11단계 검증 순서)

1. **의존성 설치 (1단계 기준):** `npm install`
2. **판정기 기기·구역·추가 확인 정상/거부 요청 실행 (6~8단계):** `npm run decider:test` 및 `npm run fixture:7`
3. **조회 폭주 탐지기 정상/의심 사건 실행 (9단계):** `npm run detect:test`
4. **사본 검증·단건 복원·감사 이력 보존 확인 (10단계):** `node scripts/recovery-tool.mjs`
5. **실배포 공개 키 제거·정적 `/data.json` 차단·무로그인/위조 토큰 거부·원본 DB API 차단·판정기/탐지기/복원/기기 승인 웹앱 자기 점검 (1~11단계):** `npm run bundle`
6. **미실행 항목 안내:** 실제 운영 심판/엔진의 라이브 계정 A·B 토큰을 사용한 배포 엔드포인트 왕복 시험 및 반 엔진 실시간 회수 집행은 로컬 환경에 운영 비밀 토큰이 없으므로 **미실행** 상태로 유지합니다.
