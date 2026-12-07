# BYTE BACK 방어전 — 5단계: 자료 요청과 로그인을 서버 한곳으로 모읍니다

이 저장소는 브라우저 코드(`public/index.html`)에서 Supabase 공개 키와 외부 SDK를 모두 제거하고, 로그인(`POST /api/login`)과 메모 CRUD(`/api/memos`, `/api/memos/:id`)를 모두 Vercel 서버 함수로 일원화한 5단계 작업본입니다.

## 현재 작동하는 기능 및 실행 방법

- **화면 공개 키 제거 및 서버 로그인:** `public/index.html`은 `sb_publishable_` 공개 키 없이 `/api/login`으로 이메일·비밀번호를 전송하며, 서버 함수가 서버 전용 키로 Supabase Auth 토큰을 발급해 반환합니다.
- **서버 함수 단일 경로 및 소유자 검증:** `api/memos.js`와 `api/memos/[id].js`는 `src/verify-login.mjs`로 `Bearer` 토큰을 검증하고 본인 `owner_id` 메모만 읽기·추가·수정·삭제를 허용합니다.
- **원본 DB 직접 권한 회수:** `public.memos` 테이블의 `PUBLIC`·`anon`·`authenticated` 권한을 회수(`REVOKE ALL`)해 원본 REST API(`originalApiUrl`) 직접 호출을 차단했습니다.
- **로컬 빌드 및 제출 묶음 생성:** `npm run build -- --local` 실행 후 Vercel 배포가 `Ready`가 되면 `npm run bundle`로 `artifacts/submission.json`을 생성합니다.
