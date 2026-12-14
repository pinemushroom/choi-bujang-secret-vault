# BYTE BACK 방어전 — 9단계: 도플갱어를 찾고 권한을 거둡니다

이 저장소는 1~8단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 권한 회수·기기 등록 판정(`device_registered`)·복합 이상 접속 추가 확인(`step_up_required`)·자료 구역 분리(`resource_zone_policy`) 위에, 9단계 조회 폭주 탐지(`burst_read`)를 추가한 작업본입니다.

## 현재 작동하는 기능

- **조회 폭주 탐지기 (`src/detect.mjs`):** `docs/DETECT_EVENTS.md` 계약의 `at`·`method`·`identity.sub` 세 값만 읽어 같은 가명 사용자의 `GET` 조회가 어느 10분 구간에서든 120건을 넘으면 `{ action: 'propose_revocation', reasonCode: 'burst_read', subject }`를 반환하고, 120건 이하·10분 밖 분산 조회·타 사용자 혼합 사건에는 `{ action: 'observe' }`를 반환합니다. *(로컬 가상 사건 탐지 구현이며 운영 반 엔진의 실시간 사건 전달 및 회수 집행은 별도 연결이 필요합니다.)*
- **판정기 구역·기기·추가 확인 규칙 (`src/decider.mjs`):** `docs/DECIDER_REQUEST.md` 계약 이름만 읽어 등록 기기·허용된 구역 경로·복합 이상 접속 `step_up`을 판정합니다.
- **서버 단일 경로 및 자원 구역 분리 (`api/`):** 개인 메모(`memo:`), 반 공지(`notice:`), 강사 관리(`instructor:`)를 구별하고 검증된 사용자·소유자·강사 권한을 대조합니다.

## 9단계 확인 순서 및 실행 방법

1. 저장소 루트에서 의존성을 설치합니다: `npm install`
2. 탐지기 가상 사건 연습을 실행합니다: `npm run detect:test`
3. 판정기 가상 요청 연습을 실행합니다: `npm run decider:test`
4. 변경 사항을 커밋·푸시한 뒤 `npm run bundle`을 실행해 `artifacts/submission.json` 제출 묶음을 생성합니다.
