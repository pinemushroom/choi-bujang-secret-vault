// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
export async function runAttackChecks(config) {
  if (!Number.isInteger(config?.step) || config.step < 2) {
    throw new Error('2단계 이후의 공격 점검 설정을 확인해 주세요.');
  }
  let app;
  try {
    app = new URL(config.publicAppUrl);
  } catch {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (app.protocol !== 'https:' || app.username || app.password || app.search || app.hash
      || app.pathname !== '/' || app.hostname.endsWith('.example')) {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (typeof config.sampleMarker !== 'string' || !config.sampleMarker) {
    throw new Error('가상 메모의 확인 표시를 넣어 주세요.');
  }

  const staticRes = await fetch(new URL('/data.json', app), {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  let staticExposed = false;
  if (staticRes.ok) {
    try {
      const staticData = await staticRes.json();
      staticExposed = Array.isArray(staticData?.notes) && staticData.notes.length > 0;
    } catch {
      staticExposed = false;
    }
  }

  const apiRes = await fetch(new URL('/api/memos', app), {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  let apiCount = 0;
  let markerMatched = false;
  if (apiRes.ok) {
    try {
      const apiData = await apiRes.json();
      markerMatched = apiData?.sampleMarker === config.sampleMarker;
      apiCount = Array.isArray(apiData?.notes) ? apiData.notes.length : 0;
    } catch {
      apiCount = 0;
    }
  }

  return [
    {
      attackId: 'static_data_json_blocked',
      expected: '비로그인 정적 /data.json 요청에서 메모가 0건이거나 404로 차단됨',
      observed: !staticExposed
        ? `정적 /data.json 요청에서 메모가 노출되지 않음 (HTTP ${staticRes.status})`
        : `정적 /data.json 요청에서 메모가 노출됨 (HTTP ${staticRes.status})`,
    },
    {
      attackId: 'public_api_memos_read',
      expected: '2단계 서버 API(/api/memos)에서 가상 메모 4건을 조회함',
      observed: apiRes.ok && markerMatched && apiCount === 4
        ? `서버 API(/api/memos)에서 가상 메모 ${apiCount}건 확인 표시와 함께 조회됨 (HTTP ${apiRes.status})`
        : `서버 API(/api/memos) 조회 결과 확인 필요 (HTTP ${apiRes.status}, 건수 ${apiCount})`,
    },
  ];
}
