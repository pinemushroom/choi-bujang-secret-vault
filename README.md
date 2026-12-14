# BYTE BACK 방어전 — 8단계: 자료마다 갈 수 있는 구역을 나눕니다

이 저장소는 1~7단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 권한 회수·기기 등록 판정(`device_registered`)·복합 이상 접속 추가 확인(`step_up_required`) 위에, 8단계 자료 구역 분리(`resource_zone_policy`)와 서버 API 구역·소유자·강사 권한 재대조를 추가한 작업본입니다.

## 현재 작동하는 기능

- **구역별 자원 ID 구분 (`memo:`, `notice:`, `instructor:`):** 개인 메모(`api/memos.js`, `api/memos/[id].js`)는 `memo:<id>`, 반 공지(`api/notices.js`, `api/notices/[id].js`)는 `notice:<id>`, 강사 관리 경로(`api/instructor.js`)는 `instructor:manage` 자원 ID와 `X-Resource-Zone`/`X-Resource-Id` 헤더로 구별되며 기존 화면 메뉴와 주소는 그대로 보존됩니다.
- **판정기 구역 규칙 (`src/decider.mjs`):** `docs/DECIDER_REQUEST.md` 계약의 18개 항목만 읽어 단일 메모 조회·수정(`GET/PUT/PATCH/DELETE /notes/:id`, `/api/notes/:id`, `/api/memos/:id`)과 반 공지 읽기(`GET /notices`, `GET /notices/:id`, `GET /api/notices`, `GET /api/notices/:id`)만 허용하고, 메모 전체 목록·반 공지 쓰기·강사 자료·쿼리 기능 선택·`:id` 깊이 예약 경로(`export` 등)·알 수 없는 경로는 모두 거부합니다.
- **자료 API 소유자·강사 권한 재대조:** 각 API에서 토큰으로 검증된 사용자와 저장된 `owner_id` 또는 서버 환경변수(`INSTRUCTOR_USER_IDS`) 기반 강사 권한을 다시 대조하며, 요청 본문의 `role`·`owner_id` 위조 시도를 거부합니다.

## 8단계 확인 순서 및 실행 방법

1. 저장소 루트에서 의존성을 설치합니다: `npm install`
2. 판정기 연습을 실행합니다: `npm run decider:test`
3. 변경 사항을 커밋·푸시한 뒤 `npm run bundle`을 실행해 `artifacts/submission.json` 제출 묶음을 생성합니다.
