# BYTE BACK 방어전 — 12단계: 탈환 작전실을 완성합니다

이 저장소는 기준 커밋 `fb80d2b76d32da4480e4bd767770da387eae408d`(`11단계 저장점`)을 검사한 뒤, 1~11단계의 모든 방어 기능 위에 **12단계 탈환 작전실(`api/war-room.js`, `src/war-room.mjs`, `scripts/war-room-report.mjs`, `public/index.html`)**을 완성한 최종 방어전 저장소입니다.

> **판정 기준 안내:** 화면의 요약·안내 문구는 통과 근거가 아니며, 최종 총공세 클리어는 **12단계 통과**와 심판 서버의 **41종 공격 방어 판정**으로 결정됩니다.

---

## 학생 구현 몫과 제공 엔진 출처 구분

| 구분 | 출처 | 담당 파일 및 역할 |
| :--- | :--- | :--- |
| **제공 엔진 · 플랫폼** | **ALEPH SDP 엔진** (`aleph.decision.v1` 계약 `docs/DECIDER_REQUEST.md`, 가상 사건 계약 `docs/DETECT_EVENTS.md`, 운영 신원 확인·심판 서버 `judgeIssuer`, XDR 픽스처 `xdr/`) | 요청·사건 스키마 계약 정의, 운영 반 엔진 릴레이·심판 채점 |
| **학생 판정기** | 학생 구현 | `src/decider.mjs` (`device_registered`, `step_up_required`, `resource_zone_policy` 규칙 판정) |
| **학생 탐지 규칙** | 학생 구현 | `src/detect.mjs` (10분 윈도우 내 120건 초과 GET 조회 폭주 탐지 `burst_read` -> `propose_revocation`) |
| **나만의 접속 앱** | 학생 구현 | `public/manifest.webmanifest`, `public/icon.svg`, `public/index.html`, `api/device.js` (설치형 웹앱 설정, 오프라인 안내, 브라우저 저장소 미사용 기기 승인 흐름) |
| **학생 자료실 API** | 학생 구현 | `api/login.js`, `api/memos.js`, `api/memos/[id].js`, `api/notices.js`, `api/notices/[id].js`, `api/instructor.js`, `api/restore.js`, `src/verify-login.mjs` |
| **복구 · 탈환 작전실** | 학생 구현 | `src/recovery.mjs`, `scripts/recovery-tool.mjs`, `src/war-room.mjs`, `api/war-room.js`, `scripts/war-room-report.mjs` (가상 메모 본문 비표시, 가린 서버 기록 대조, 1~11단계 실측 결과표, 41종 시험 미실행 구분) |

---

## 설치 · 실행 · 중지 · 복구 안내 (재현 순서)

### 1. 설치 (Install)
1. 저장소를 새로 복제하고 공식 의존성을 설치합니다:

    git clone https://[github.com/pinemushroom/choi-bujang-secret-vault.git](https://github.com/pinemushroom/choi-bujang-secret-vault.git)
    cd choi-bujang-secret-vault
    npm install

2. **비밀값 관리 원칙:** `SUPABASE_SECRET_KEY`, `SUPABASE_URL`, `INSTRUCTOR_USER_IDS`, 로그인 토큰, 기기 개인키는 코드·Git·`README.md`·제출 묶음에 포장하지 않으며, 배포 환경(Vercel 프로젝트 설정의 비밀 환경변수 입력란)에만 등록합니다.

### 2. 실행 및 재현 검증 순서 (Run & Reproduce)
1. **정적 빌드 및 공개 키·`/data.json` 차단 확인 (1~5단계):** `npm run build`
2. **학생 판정기 검증 — ALEPH SDP 엔진 계약 준수 (6~8단계):** `npm run decider:test` 및 `npm run fixture:7`
3. **학생 탐지 규칙 검증 (9단계):** `npm run detect:test`
4. **사전 백업 해시 검증 및 단건 복구 검증 (10단계):** `node scripts/recovery-tool.mjs`
5. **탈환 작전실 실측 요약 및 1~11단계 정상·금지 요청 결과표 출력 (12단계):** `npm run warroom:report`
6. **전체 자기 점검 및 제출 묶음(`artifacts/submission.json`) 생성 (1~12단계):** `npm run bundle`

### 3. 중지 (Stop & Revoke)
1. **로컬 점검 프로세스 중지:** 터미널에서 실행 중인 명령을 `Ctrl + C`로 종료하고 브라우저 탭을 닫습니다(토큰과 기기 키는 브라우저 저장소에 남지 않고 즉시 소멸합니다).
2. **기기 승인 즉시 중지(회수):** 접속 앱 화면의 **「기기 승인 해제」**(`POST /api/device` `{ "action": "revoke" }`)를 실행하면 즉시 `deviceRegistered: false`로 전환되어 판정기(`src/decider.mjs`)가 `deny(device_not_registered)`를 반환하고 보호 자료 열람이 차단됩니다.
3. **배포 서비스 중지:** 운영 중지가 필요하면 Vercel 대시보드에서 배포를 비활성화하거나 `SUPABASE_SECRET_KEY`를 회수합니다.

### 4. 복구 (Recovery)
1. **사본 및 해시 재검증(중단 분기):** `recovery/safe-policy.snapshot.json`과 `recovery/safe-policy.sha256`를 다시 읽어 버전(`safe-policy-v1-step9`)과 SHA-256 해시를 검증합니다. 파일이 없거나 해시가 불일치하면 즉시 중단합니다.
2. **지정 메모 한 건 복원 및 기록 보존:** `recovery/private-memos-backup.json`에서 시험 계정 B(`account_b`)의 지정 가상 메모 한 건(`b0000000-0000-4000-8000-000000000002`)만 ID·소유자·내용 SHA-256 해시 일치 확인 후 `POST /api/restore`로 복원하고, 다른 메모·서비스 규칙·`recovery/audit-log.jsonl` 감사 기록은 보존합니다.
3. **복구 후 무결성 재확인:** `node scripts/recovery-tool.mjs` 및 `npm run warroom:report`로 복구 버전과 감사 기록 건수가 가린 서버 기록과 일치하는지 확인합니다.
