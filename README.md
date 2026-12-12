# BYTE BACK 방어전 — 7단계: 평소와 다른 접속은 다시 확인합니다

이 저장소는 1~6단계에서 구축한 서버 단일 경로 인증·소유자 검증·DB 직접 권한 회수·기기 등록 판정(`device_registered`) 위에, 7단계 복합 이상 접속 추가 확인 규칙(`step_up_required`)을 더한 작업본입니다.

## 현재 작동하는 기능

- **신호 출처 검증 및 복합 이상 접속 추가 확인 (`src/decider.mjs`):** `docs/DECIDER_REQUEST.md` 계약의 18개 항목만 읽고, `signals.source`가 검증된 엔진 출처(`judge_fixture`, `engine`)가 아니거나 값이 비어 있으면 임의의 정상값으로 채우지 않습니다. 평소와 다른 시각·처음 보는 네트워크·단시간 대량 조회 사건이 겹치는 복합 이상 접속은 `step_up`(`step_up_required`)으로 보내고, 지역 단일 신호만으로는 영구 차단하지 않습니다.
- **기존 기기 규칙 및 1~5단계 보존:** 미등록 기기(`deviceRegistered !== true`)는 `device_not_registered`로 거부하며, `public/index.html` 무공개키 로그인(`/api/login`)과 `/api/memos` 소유자 검증, `public.memos` 직접 권한 회수는 그대로 유지됩니다.
- **실제 재로그인 실측 상태:** 현재 실제 배포 경로(`signals.source === "none"`)에는 제공 엔진의 재로그인 시각 검증 릴레이가 연결되어 있지 않으므로, 가상 사건 규칙만 시험하고 실제 운영 경로 재로그인 전후 자료 차단은 **미실행**으로 남깁니다.

## 7단계 판정기 확인 순서 및 실행 방법

1. 저장소 루트에서 의존성을 설치합니다: `npm install`
2. 가상 사건 기본 연습을 실행합니다: `npm run fixture:7` (`정상 사건: allow`, `복합 이상 사건: step_up` 확인)
3. 판정기 전체 연습을 실행합니다: `npm run decider:test` (`등록 기기의 정상 요청`, `미등록 기기의 가상 요청`, `복합 이상 접속`, `다시 확인한 복합 이상 접속` 4건 모두 `통과` 확인)
4. 변경 사항을 커밋·푸시한 뒤 `npm run bundle`을 실행해 `artifacts/submission.json` 제출 묶음을 생성합니다.
