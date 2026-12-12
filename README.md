# BYTE BACK 방어전 — 6단계: 등록한 기기만 자료실에 들어옵니다

이 저장소는 1~5단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 직접 권한 회수 구조 위에, 6단계 기기 등록 여부(`deviceRegistered`) 판정 규칙(`device_registered`)을 추가한 작업본입니다.

## 현재 작동하는 기능

- **기기 등록 기반 판정 (`src/decider.mjs`):** `docs/DECIDER_REQUEST.md` 계약에 따라 로그인 주체(`subjectId`), 기기(`deviceId`), 경로(`route`/`path`)와 함께 `deviceRegistered === true`인 요청만 `allow`(`approved`)로 허용하고, 미등록이거나 값이 없으면 `deny`와 이유 코드 `device_not_registered`로 거부합니다.
- **서버 단일 경로 및 소유자 검증 (1~5단계 보존):** `public/index.html`은 Supabase 공개 키 없이 `POST /api/login`으로 로그인하고, `/api/memos` 및 `/api/memos/:id`가 토큰과 본인 `owner_id`를 검증하며, `public.memos` 직접 권한 회수(`originalApiUrl` 차단)가 유지됩니다.

## 6단계 판정기 확인 순서 및 실행 방법

1. 저장소 루트에서 의존성을 설치합니다: `npm install`
2. 판정기 가상 요청 연습을 실행합니다: `npm run decider:test`
3. 출력에서 `통과 · 등록 기기의 정상 요청`과 `통과 · 미등록 기기의 가상 요청`(`deny` · `device_not_registered`)이 모두 표시되는지 확인합니다. *(이 명령은 가상 요청 연습이며 실제 심판 판정은 포털 제출 시 별도로 실행됩니다.)*
4. 변경 사항을 커밋·푸시한 뒤 `npm run bundle`을 실행해 `artifacts/submission.json` 제출 묶음을 생성합니다.
