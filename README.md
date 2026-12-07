# BYTE BACK 방어전 — 2단계: 자료를 코드 밖으로 옮깁니다

이 저장소는 정적 파일(`data.json`, `public/data.json`)에 노출되던 가상 메모 네 건을 코드 밖 학습용 Supabase DB로 분리하고, Vercel 서버 함수(`/api/memos`)를 통해서만 조회하도록 전환한 2단계 작업본입니다.

## 현재 작동하는 기능 및 실행 방법

- **정적 공개 파일 제거:** 루트 `data.json`은 빈 목록(`"notes": []`)으로 비웠고, `npm run build`(`scripts/build-public.mjs`)는 `step >= 2`에서 `public/data.json`을 생성하지 않습니다(배포 시 `/data.json`은 `404`, `/aleph.json`은 정상 생성).
- **DB 및 RLS 격리:** `public.memos` 테이블에 `owner_id uuid` 컬럼(외래키 없음)을 두고 RLS를 활성화했으며, `anon` 및 `authenticated` 역할의 접근 권한을 차단했습니다.
- **서버 API 조회:** `api/memos.js`가 서버 환경변수 `SUPABASE_URL`과 `SUPABASE_SECRET_KEY`만 사용해 Supabase REST API에서 가상 메모 네 건을 읽고, `public/index.html`이 `/api/memos`를 호출해 화면에 표시합니다.
- **로컬 빌드 확인:** `npm run build -- --local` 실행 시 `public/data.json`이 생성되지 않음을 확인할 수 있습니다.

## 남은 보안 약점 (공개 API)

- **미인증 공개 엔드포인트:** 현재 `/api/memos` 주소는 로그인이나 세션·토큰 검증 없이 누구나 호출할 수 있는 공개 API입니다.
- **유지 범위:** 3단계 인증·인가 도입 전까지는 비로그인 요청에도 응답할 수 있으므로, 테이블에는 반드시 실습용 가상 메모만 유지합니다.

## 최신 배포 및 GitHub 최신 파일 가상 메모 검색 절차

1. **GitHub 최신 파일 검색:**
   ```bash
   git grep -E "실습용 가상 과제 기록|실습용 가상 포트폴리오 기록|실습용 가상 리추얼 기록|실습용 가상 행정 기록" HEAD
   ```
   - **검색 결과:** `0건` (최신 커밋 트리 및 `data.json`, `public/index.html`에 가상 메모 문장이 존재하지 않음).
2. **현재 배포 파일 검색:**
   ```bash
   curl -i https://<본인-배포-주소>.vercel.app/data.json
   curl -s https://<본인-배포-주소>.vercel.app/ | grep -E "실습용 가상 (과제|포트폴리오|리추얼|행정) 기록"
   ```
   - **검색 결과:** `/data.json`은 `404 Not Found`를 반환하며, 정적 HTML 본문에도 가상 메모 문장이 포함되지 않음(`0건`).

> **주의 (과거 노출 한계):** 최신 커밋과 최신 배포에서 메모를 제거했더라도, **이전 공개 커밋 이력(`git log`)과 과거 배포 URL이 남아 있는 한 과거에 발생한 노출 자체는 해소되지 않습니다.** 실제 운영 환경이라면 키 폐기·교체 및 이력 정리가 별도로 필요합니다.
