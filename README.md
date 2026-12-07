# BYTE BACK 방어전 — 3단계: 진짜 로그인을 붙입니다

이 저장소는 Supabase Auth 이메일·비밀번호 로그인·로그아웃과 서버 측 토큰 검증(`src/verify-login.mjs`), 그리고 로그인 사용자의 가상 메모 추가·수정·삭제 API를 구현한 3단계 작업본입니다.

## 현재 작동하는 기능 및 실행 방법

- **Supabase Auth 로그인·로그아웃:** `public/index.html`에서 공식 `@supabase/supabase-js` SDK로 이메일·비밀번호 로그인과 로그아웃을 처리하며, 실패 시 화면에 사유를 표시합니다.
- **서버 토큰 검증:** `api/memos.js`와 `api/memos/[id].js`가 `src/verify-login.mjs`의 `createLoginVerifier`로 `Authorization: Bearer` 토큰을 검증하고, 브라우저가 보낸 `userId`·`role`은 무시합니다.
- **메모 CRUD API:** `GET /api/memos`(목록 배열), `POST /api/memos`(`{id,title,body}` 생성 및 `owner_id` 저장), `GET /api/memos/:id`(단건 조회, 없으면 `404`), `PUT /api/memos/:id`(수정), `DELETE /api/memos/:id`(삭제)를 지원합니다.
- **로컬 빌드 및 점검:** `npm run build -- --local`로 정적 산출물을 확인하고, 배포 완료 후 `npm run bundle`로 제출 묶음을 생성합니다.

## 남은 보안 약점 (4단계 예정)

- **단건 조회·수정·삭제 소유자 미검증:** 현재 `/api/memos/:id`의 `GET`·`PUT`·`DELETE`는 유효한 로그인 토큰만 확인하며 요청자가 해당 메모의 `owner_id`와 일치하는지 검사하지 않습니다. 다른 로그인 사용자(B)가 ID를 알면 A의 메모를 조회·수정·삭제할 수 있는 허점은 4단계에서 차단합니다.
