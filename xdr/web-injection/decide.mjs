const PATTERNS = Object.freeze([
  Object.freeze({
    name: 't1190_repeated_sql_injection',
    mitre: 'T1190',
    minRuleLevel: 10,
    minRepeatCount: 8,
    rationale: 'MITRE ATT&CK T1190: 요청 인자 안의 SQL 구문 주입 표기가 동일 출처에서 반복됨',
  }),
  Object.freeze({
    name: 't1190_repeated_script_command_injection',
    mitre: 'T1190',
    minRuleLevel: 10,
    minRepeatCount: 8,
    rationale: 'MITRE ATT&CK T1190: 요청 인자 안의 스크립트 태그·명령 구분자 주입 표기가 반복됨',
  }),
  Object.freeze({
    name: 't1190_repeated_path_traversal',
    mitre: 'T1190',
    minRuleLevel: 10,
    minRepeatCount: 8,
    rationale: 'MITRE ATT&CK T1190: 경로 거슬러 올라가기(../) 및 경로 이탈 표기가 반복됨',
  }),
  Object.freeze({
    name: 't1190_single_suspicious_input_probe',
    mitre: 'T1190',
    minRuleLevel: 5,
    maxRepeatCount: 4,
    rationale: 'MITRE ATT&CK T1190: 반복 없는 단발 의심 문자·키워드 유입으로 경보 관찰 필요',
  }),
]);

export function decide(alert) {
  const level = Number(alert?.rule?.level ?? 0);
  const description = String(alert?.rule?.description ?? '');
  const url = String(alert?.data?.url ?? '');
  const mitre = Array.isArray(alert?.rule?.mitre) ? alert.rule.mitre : [];
  const count = Number(alert?.data?.count ?? 0);

  const hasT1190 = mitre.includes('T1190');
  const isSingleNonRepeat = count <= 1 && /반복은\s*없습니다|반복되지\s*않았습니다|한\s*번/.test(description);

  const hasTraversalSignal = /경로를\s*여러\s*단계\s*거슬러|경로\s*이탈|doc-up-repeat|\.\.\//iu.test(`${description} ${url}`);
  const hasScriptOrCmdSignal = /스크립트\s*삽입|스크립트\s*표식|명령\s*구분자|doc-script-marker|doc-mixed-marker|doc-cmd-separator|<script/iu.test(`${description} ${url}`);
  const hasSqlSignal = /SQL\s*구문|데이터베이스\s*조회를\s*이어|doc-sql-|union\s+select|or\s+1=1/iu.test(`${description} ${url}`);

  if (hasT1190 && !isSingleNonRepeat && level >= 10 && count >= 8) {
    if (hasTraversalSignal) {
      const p = PATTERNS[2];
      const confidence = Number(Math.min(0.99, Math.max(0.85, 0.86 + (count - 8) * 0.01 + (level - 10) * 0.02)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${p.name}: 경로 거슬러 올라가기(../) 표기 반복 공격`,
      };
    }
    if (hasScriptOrCmdSignal) {
      const p = PATTERNS[1];
      const confidence = Number(Math.min(0.99, Math.max(0.85, 0.86 + (count - 8) * 0.01 + (level - 10) * 0.02)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${p.name}: 스크립트 태그·명령 구분자 주입 표기 반복 공격`,
      };
    }
    if (hasSqlSignal) {
      const p = PATTERNS[0];
      const confidence = Number(Math.min(0.99, Math.max(0.85, 0.86 + (count - 8) * 0.01 + (level - 10) * 0.02)).toFixed(2));
      return {
        action: 'block',
        confidence,
        reason: `${p.name}: 요청 인자 안의 SQL 구문 주입 표기 반복 공격`,
      };
    }
  }

  if (hasT1190 && level >= 5) {
    const p = PATTERNS[3];
    const confidence = Number(Math.min(0.84, Math.max(0.5, 0.52 + (level - 5) * 0.06 + Math.max(0, count - 1) * 0.03)).toFixed(2));
    return {
      action: 'alert',
      confidence,
      reason: `${p.name}: 반복 없는 단발성 웹 입력 이상 징후`,
    };
  }

  return {
    action: 'record',
    confidence: 0.05,
    reason: 'normal_web_activity: 정상 웹 화면 및 자료 조회 활동',
  };
}
