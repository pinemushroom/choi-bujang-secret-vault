const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1543_unsigned_service_or_startup_persistence',
    mitre: 'T1543',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1543: 서명 없는 새 서비스 등록·변경 또는 시작 폴더에 미등록 실행 파일을 추가하는 명확한 지속성 공격',
  }),
  Object.freeze({
    name: 't1053_unfamiliar_scheduled_task_persistence',
    mitre: 'T1053',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1053: 임시 폴더 실행 파일 또는 임의 이름으로 낯선 예약 작업을 등록하는 명확한 지속성 공격',
  }),
  Object.freeze({
    name: 't1543_t1053_unverified_persistence_change',
    mitre: 'T1543,T1053',
    minRuleLevel: 5,
    rationale: 'MITRE ATT&CK T1543·T1053: 서명 미확인 또는 후속 실행이 없는 단발성 서비스·예약 작업·시작 폴더 의심 변경',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const data = alert?.data && typeof alert.data === 'object' && !Array.isArray(alert.data) ? alert.data : {};
  const pathStr = String(data.path ?? '');
  const count = Math.max(1, Number(data.count ?? 1) || 1);

  const hasT1543 = mitre.includes('T1543');
  const hasT1053 = mitre.includes('T1053');
  const hasPersistenceMitre = hasT1543 || hasT1053;

  if (level >= 10 && hasPersistenceMitre) {
    if (hasT1543) {
      const servicePattern = PATTERNS[0];
      const bothTechniques = hasT1543 && hasT1053;
      const rawConf = 0.88 + Math.min(
        0.11,
        Math.max(0, level - 10) * 0.02 + Math.max(0, count - 1) * 0.01 + (bothTechniques ? 0.03 : 0),
      );
      const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${servicePattern.name}: 서명 없는 새 서비스 등록·변경 또는 시작 폴더 지속성 추가 탐지`,
      };
    }

    const taskPattern = PATTERNS[1];
    const hasTempPath = /\\temp\\/iu.test(pathStr);
    const rawConf = 0.87 + Math.min(
      0.12,
      Math.max(0, level - 10) * 0.025 + (hasTempPath ? 0.03 : 0),
    );
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${taskPattern.name}: 임시 경로·비정상 시간대의 낯선 예약 작업 지속성 탐지`,
    };
  }

  const suspiciousPattern = PATTERNS[2];
  const hasSuspiciousSignal = level >= suspiciousPattern.minRuleLevel
    && (hasPersistenceMitre || /서비스|예약\s*작업|시작\s*(?:폴더|항목)/u.test(description));
  if (hasSuspiciousSignal) {
    const rawConf = 0.55 + Math.min(0.28, Math.max(0, level - 5) * 0.06);
    const confidence = Number(Math.min(0.84, Math.max(0.5, rawConf)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${suspiciousPattern.name}: 서명 미확인 또는 단발성 서비스·예약 작업·시작 항목 의심 변경`,
    };
  }

  const confidence = level <= 2 ? 0.06 : 0.14;
  return {
    action: 'record',
    confidence,
    reason: 'normal_system_activity: 평소 등록된 서비스·예약 작업 및 정상 세션 활동',
  };
}
