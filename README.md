# BYTE BACK 방어전 — 5단계: 자료 요청을 서버 한곳으로 모읍니다

이 저장소는 브라우저의 모든 메모 조회·추가·수정·삭제 요청을 Vercel 서버 함수(`/api/memos`, `/api/memos/:id`)로 일원화하고, 학습용 DB `public.memos` 테이블에 대한 `PUBLIC`·`anon`·`authenticated` 직접 권한을 회수한 5단계 작업본입니다.

## 현재 작동하는 기능 및 실행 방법

- **서버 함수 단일 경로:** `public/index.html`은 Supabase Auth 로그인·로그아웃만 수행하며, 메모 CRUD는 모두 `/api/memos` 및 `/api/memos/:id` 서버 함수를 호출합니다.
- **인증 및 소유자 검증 유지:** `api/memos.js`와 `api/memos/[id].js`는 `src/verify-login.mjs`로 `Authorization: Bearer` 토큰을 검증하고, 확인된 사용자 ID와 `owner_id`가 일치하는 본인 메모만 읽기·추가·수정·삭제를 허용합니다.
- **원본 DB 직접 권한 회수:** `public.memos` 테이블의 `PUBLIC`, `anon`, `authenticated` 권한을 회수(`REVOKE ALL`)해 공개 키(`apikey`)로 원본 REST API(`originalApiUrl`)를 직접 호출할 수 없도록 차단했습니다.
- **로컬 빌드 및 제출 묶음 생성:** `npm run build -- --local`로 `/aleph.json` 생성 및 `/data.json` 미생성을 확인하고, 배포가 `Ready`가 된 뒤 `npm run bundle`로 `artifacts/submission.json`을 생성합니다.
