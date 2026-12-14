// 9단계에서 학생이 채우는 탐지 함수입니다.
// 반 엔진이 검증한 사건의 at, method, identity.sub 세 값만 읽으며, 회수 API 호출이나 기기 권한 변경은 하지 않습니다.
const WINDOW_MS = 10 * 60 * 1000;
const BURST_READ_THRESHOLD = 120;

export function detect(events) {
  if (!Array.isArray(events)) {
    throw new TypeError('invalid_detection_events');
  }

  const getTimesBySubject = new Map();

  for (const event of events) {
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
      continue;
    }

    const rawAt = event.at;
    const rawMethod = event.method;
    const rawIdentity = event.identity;
    const rawSub = rawIdentity && typeof rawIdentity === 'object' && !Array.isArray(rawIdentity)
      ? rawIdentity.sub
      : undefined;

    if (typeof rawAt !== 'string' || !rawAt.trim()) continue;
    const atMs = Date.parse(rawAt);
    if (!Number.isFinite(atMs)) continue;

    if (typeof rawMethod !== 'string' || rawMethod.trim().toUpperCase() !== 'GET') continue;

    if (typeof rawSub !== 'string') continue;
    const sub = rawSub.trim();
    if (!sub) continue;

    let list = getTimesBySubject.get(sub);
    if (!list) {
      list = [];
      getTimesBySubject.set(sub, list);
    }
    list.push(atMs);
  }

  for (const [subject, times] of getTimesBySubject.entries()) {
    if (times.length <= BURST_READ_THRESHOLD) {
      continue;
    }

    times.sort((a, b) => a - b);

    let left = 0;
    for (let right = 0; right < times.length; right += 1) {
      while (times[right] - times[left] > WINDOW_MS) {
        left += 1;
      }
      if (right - left + 1 > BURST_READ_THRESHOLD) {
        return {
          action: 'propose_revocation',
          reasonCode: 'burst_read',
          subject,
        };
      }
    }
  }

  return { action: 'observe' };
}
