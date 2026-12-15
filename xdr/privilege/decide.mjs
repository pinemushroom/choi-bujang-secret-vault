const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1078_unauthorized_admin_group_escalation',
    mitre: 'T1078',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1078: 일반 계정의 관리자 그룹 편입 또는 반복 재추가로 고권한을 확보하는 명확한 권한 가로채기 공격',
  }),
  Object.freeze({
    name: 't1068_unfamiliar_or_offhours_privileged_execution',
    mitre: 'T1068',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1068: 처음 보는 주소·업무 시간 외 관리자 명령 실행 또는 세션 권한 탈취를 통한 명확한 권한 상승 공격',
  }),
  Object.freeze({
    name: 't1068_t1078_low_impact_privilege_or_group_event',
    mitre: 'T1068,T1078',
    minRuleLevel: 5,
    rationale: 'MITRE ATT&CK T1068·T1078: 관리자 그룹 외 일반 그룹 변경이나 취소·실패로 끝난 단발성 권한 상승 의심 시도',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const data = alert?.data && typeof alert.data === 'object' && !Array.isArray(alert.data) ? alert.data : {};
  const group = String(data.group ?? '').trim().toLowerCase();
  const count = Math.max(1, Number(data.count ?? 1) || 1);

  const hasT1068 = mitre.includes('T1068');
  const hasT1078 = mitre.includes('T1078');
  const hasPrivilegeMitre = hasT1068 || hasT1078;

  if (level >= 10 && hasPrivilegeMitre) {
    const isAdminGroupEscalation = group === 'administrators'
      || /관리자\s*그룹/.test(description);
    if (isAdminGroupEscalation) {
      const groupPattern = PATTERNS[0];
      const bothTechniques = hasT1068 && hasT1078;
      const rawConf = 0.88 + Math.min(
        0.11,
        Math.max(0, level - 10) * 0.02 + Math.max(0, count - 1) * 0.015 + (bothTechniques ? 0.03 : 0),
      );
      const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${groupPattern.name}: 관리자 그룹 무단 추가·권한 변경 탐지`,
      };
    }

    const execPattern = PATTERNS[1];
    const bothTechniques = hasT1068 && hasT1078;
    const rawConf = 0.87 + Math.min(
      0.12,
      Math.max(0, level - 10) * 0.025 + (bothTechniques ? 0.03 : 0),
    );
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${execPattern.name}: 비정상 주소·업무 시간 외 관리자 권한 명령 실행 탐지`,
    };
  }

  const suspiciousPattern = PATTERNS[2];
  const hasSuspiciousSignal = level >= suspiciousPattern.minRuleLevel
    && (hasPrivilegeMitre || /권한|관리자|그룹/.test(description));
  if (hasSuspiciousSignal) {
    const rawConf = 0.54 + Math.min(0.28, Math.max(0, level - 5) * 0.06);
    const confidence = Number(Math.min(0.84, Math.max(0.5, rawConf)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${suspiciousPattern.name}: 일반 그룹 변경 또는 후속 악용 없는 단발성 권한 의심 시도`,
    };
  }

  const confidence = level <= 2 ? 0.06 : 0.14;
  return {
    action: 'record',
    confidence,
    reason: 'normal_account_activity: 정상 계정 로그인·조회 및 일반 업무 활동',
  };
}
