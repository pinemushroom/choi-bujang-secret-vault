const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1190_scanner_probe_with_jndi_payload',
    cve: 'CVE-2021-44228',
    mitre: 'T1190',
    minRuleLevel: 10,
    rationale: 'CVE-2021-44228 및 MITRE ATT&CK T1190: 알려진 취약점 점검 도구의 탐색 흔적과 ${jndi:...} 원격 조회 구문이 결합된 명확한 악용 요청',
  }),
  Object.freeze({
    name: 'cve_2021_44228_jndi_lookup_exploit',
    cve: 'CVE-2021-44228',
    mitre: 'T1190',
    minRuleLevel: 10,
    rationale: 'CVE-2021-44228 및 MITRE ATT&CK T1190: 요청 머리글 또는 인자 안의 ${jndi:...} 원격 조회 구문을 이용한 명확한 취약점 악용 요청',
  }),
  Object.freeze({
    name: 't1190_cve_keyword_or_fragment_probe',
    cve: 'CVE-2021-44228',
    mitre: 'T1190',
    minRuleLevel: 5,
    rationale: 'CVE-2021-44228 및 MITRE ATT&CK T1190: 완전한 원격 조회 구문 없이 취약점 키워드나 잘린 조회 형태만 포함된 의심 시도',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const data = alert?.data && typeof alert.data === 'object' && !Array.isArray(alert.data) ? alert.data : {};
  const url = String(data.url ?? '');
  const useragent = String(data.useragent ?? '');
  const count = Math.max(1, Number(data.count ?? 1) || 1);

  const extraFields = Object.entries(data)
    .filter(([k, v]) => k !== 'srcip' && k !== 'srcuser' && typeof v === 'string')
    .map(([, v]) => v)
    .join(' ');
  const payloadText = `${url} ${useragent} ${extraFields}`.trim();

  const hasT1190 = mitre.includes('T1190');
  const hasJndiSyntax = /\$\{\s*jndi\s*:/iu.test(payloadText);
  const explicitlyNoExploit = /(?:조회|악용)\s*구문은\s*없습니다|완전한\s*구문은\s*아닙니다/iu.test(description);
  const hasScannerTrace = /점검\s*흔적|점검\s*도구|probe=/iu.test(`${description} ${payloadText}`);

  if (hasJndiSyntax && !explicitlyNoExploit && (hasT1190 || level >= 10)) {
    if (hasScannerTrace) {
      const scannerPattern = PATTERNS[0];
      const rawConf = 0.90 + Math.min(0.09, Math.max(0, level - 10) * 0.02 + Math.max(0, count - 1) * 0.005);
      const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${scannerPattern.name}: 알려진 취약점 점검 흔적과 원격 조회 구문(${'${jndi:...}'}) 결합 탐지`,
      };
    }

    const exploitPattern = PATTERNS[1];
    const bothHeaderAndUrl = /\$\{\s*jndi\s*:/iu.test(url) && /\$\{\s*jndi\s*:/iu.test(useragent);
    const rawConf = 0.87 + Math.min(
      0.12,
      Math.max(0, level - 10) * 0.02 + Math.max(0, count - 1) * 0.005 + (bothHeaderAndUrl ? 0.03 : 0),
    );
    const confidence = Number(Math.min(0.99, Math.max(0.85, rawConf)).toFixed(2));
    return {
      action: 'block',
      confidence,
      reason: `${exploitPattern.name}: 요청 머리글 또는 인자 안의 원격 조회 구문(${'${jndi:...}'}) 탐지`,
    };
  }

  const probePattern = PATTERNS[2];
  const hasKeywordOrSuspiciousSignal = hasT1190
    || (level >= probePattern.minRuleLevel && /cve-2021-44228|jndi|취약점/iu.test(`${description} ${payloadText}`));
  if (hasKeywordOrSuspiciousSignal) {
    const rawConf = 0.54 + Math.min(0.26, Math.max(0, level - 5) * 0.05 + Math.max(0, count - 1) * 0.04);
    const confidence = Number(Math.min(0.84, Math.max(0.5, rawConf)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${probePattern.name}: 원격 조회 구문 미포함 취약점 키워드·단편 의심 시도`,
    };
  }

  const confidence = level <= 2 ? 0.05 : 0.12;
  return {
    action: 'record',
    confidence,
    reason: 'normal_web_activity: 공개 취약점 악용 징후 없는 정상 요청',
  };
}
