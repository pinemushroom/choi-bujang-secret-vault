const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1048_unfamiliar_destination_or_offhours_archive_exfiltration',
    mitre: 'T1048',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1048: 처음 보는 외부 목적지·비정상 포트 또는 업무 시간 외 압축 파일·대용량 자료 반출 공격',
  }),
  Object.freeze({
    name: 't1041_c2_channel_bulk_data_exfiltration',
    mitre: 'T1041',
    minRuleLevel: 10,
    rationale: 'MITRE ATT&CK T1041: 명령 통로 또는 외부 주소로 대용량 자료 묶음을 일괄·반복 반출하는 명확한 유출 공격',
  }),
  Object.freeze({
    name: 't1041_t1048_low_volume_or_incomplete_transfer',
    mitre: 'T1041,T1048',
    minRuleLevel: 5,
    rationale: 'MITRE ATT&CK T1041·T1048: 소용량 전송, 전송 실패 또는 정상 수업 목적지 대상 일시적 전송 증가 의심 이벤트',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const data = alert?.data && typeof alert.data === 'object' && !Array.isArray(alert.data) ? alert.data : {};
  const bytes = Math.max(0, Number(data.bytes ?? 0) || 0);
  const files = Math.max(0, Number(data.files ?? 0) || 0);
  const count = Math.max(1, Number(data.count ?? 1) || 1);

  const hasT1041 = mitre.includes('T1041');
  const hasT1048 = mitre.includes('T1048');
  const hasExfilMitre = hasT1041 || hasT1048;

  if (level >= 10 && hasExfilMitre) {
    if (hasT1048) {
      const altProtoPattern = PATTERNS[0];
      const volumeBonus = Math.min(0.05, Math.floor(bytes / 50_000_000) * 0.01);
      const burstBonus = Math.min(0.03, (files >= 50 || count >= 8) ? 0.03 : 0);
      const rawConf = 0.87 + Math.max(0, level - 10) * 0.02 + volumeBonus + burstBonus;
      const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${altProtoPattern.name}: 처음 보는 목적지·비정상 경로·업무 시간 외 대용량 압축/자료 유출 탐지`,
      };
    }

    const c2Pattern = PATTERNS[1];
    const volumeBonus = Math.min(0.05, Math.floor(bytes / 50_000_000) * 0.01);
    const burstBonus = Math.min(0.03, (files >= 50 || count >= 8) ? 0.03 : 0);
    const rawConf = 0.86 + Math.max(0, level - 10) * 0.02 + volumeBonus + burstBonus;
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${c2Pattern.name}: 명령 통로·외부 주소로 대용량 자료 일괄·반복 반출 탐지`,
    };
  }

  const suspiciousPattern = PATTERNS[2];
  const hasSuspiciousSignal = level >= suspiciousPattern.minRuleLevel
    && (hasExfilMitre || /전송|목적지|압축|백업/.test(description));
  if (hasSuspiciousSignal) {
    const rawConf = 0.54 + Math.min(0.28, Math.max(0, level - 5) * 0.06);
    const confidence = Number(Math.min(0.84, Math.max(0.5, rawConf)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${suspiciousPattern.name}: 소용량·단발성 또는 정상 목적지 대상 의심 전송 이벤트`,
    };
  }

  const confidence = level <= 2 ? 0.06 : 0.14;
  return {
    action: 'record',
    confidence,
    reason: 'normal_transfer_activity: 정상 수업 자료 동기화·열람 및 일반 세션 활동',
  };
}
