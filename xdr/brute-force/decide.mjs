const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1110_password_spraying_multi_account',
    mitre: 'T1110',
    minRuleLevel: 10,
    minFailures: 15,
    rationale: 'MITRE ATT&CK T1110.003: 동일 출발 주소에서 다수 계정에 연속 비밀번호 대입 시도',
  }),
  Object.freeze({
    name: 't1110_rapid_single_source_failures',
    mitre: 'T1110',
    minRuleLevel: 10,
    minFailures: 15,
    rationale: 'MITRE ATT&CK T1110.001: 짧은 시간 내 동일 출처·계정의 대량 로그인 실패 연속',
  }),
  Object.freeze({
    name: 't1110_low_volume_suspicious_failures',
    mitre: 'T1110',
    minRuleLevel: 5,
    minFailures: 3,
    rationale: 'MITRE ATT&CK T1110: 차단 임계치 미만의 반복 로그인 실패 의심 시도',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const count = Number(alert?.data?.count ?? 0);
  const accountsRaw = typeof alert?.data?.accounts === 'string' ? alert.data.accounts : '';
  const accountCount = accountsRaw
    ? accountsRaw.split(',').map((item) => item.trim()).filter(Boolean).length
    : 0;

  const hasT1110 = mitre.includes('T1110');
  const hasSuccess = /성공했습니다|유지/.test(description) && !/성공은\s*없습니다/.test(description);
  const isMultiAccount = accountCount >= 5
    || /여러\s*계정|계정\s*이름을\s*바꿔|계정\s*\d+개|서로\s*다른\s*계정/.test(description);

  const sprayPattern = PATTERNS[0];
  if (hasT1110 && level >= sprayPattern.minRuleLevel && isMultiAccount
      && (accountCount >= 5 || count >= sprayPattern.minFailures)) {
    const volume = Math.max(accountCount * 3, count);
    const rawConf = 0.86 + Math.min(0.12, (volume - 15) * 0.003 + (level - 10) * 0.02);
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${sprayPattern.name}: 여러 계정에 대한 연속 비밀번호 대입 시도`,
    };
  }

  const rapidPattern = PATTERNS[1];
  if (hasT1110 && level >= rapidPattern.minRuleLevel && count >= rapidPattern.minFailures && !hasSuccess) {
    const rawConf = 0.86 + Math.min(0.13, (count - 15) * 0.0015 + (level - 10) * 0.02);
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${rapidPattern.name}: 짧은 시간 내 동일 출처의 대량 로그인 실패 연속`,
    };
  }

  const suspiciousPattern = PATTERNS[2];
  if (hasT1110 && level >= suspiciousPattern.minRuleLevel && count >= suspiciousPattern.minFailures) {
    const rawConf = 0.52 + Math.min(0.28, (count - 3) * 0.03 + (level - 5) * 0.03);
    const confidence = Number(Math.min(0.84, Math.max(0.5, rawConf)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${suspiciousPattern.name}: 임계치 미만의 반복 로그인 실패 의심 시도`,
    };
  }

  const confidence = count === 1 ? 0.15 : 0.05;
  return {
    action: 'record',
    confidence,
    reason: 'normal_auth_activity: 정상 로그인 및 세션 활동',
  };
}
