// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다.
// docs/DECIDER_REQUEST.md 계약에 있는 항목만 읽고 응답 5개 항목 형식을 유지합니다.
export const RULE_IDS = Object.freeze(['starter.deny', 'device_registered']);

export async function decide(request) {
  if (!request || typeof request !== 'object' || request.schema !== 'aleph.decision.v1') {
    return {
      schema: 'aleph.decision.v1',
      requestId: typeof request?.requestId === 'string' ? request.requestId : '',
      decision: 'deny',
      reasonCode: 'starter_not_ready',
      ruleIds: [RULE_IDS[0]],
    };
  }

  if (request.deviceRegistered !== true) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'device_not_registered',
      ruleIds: ['device_registered'],
    };
  }

  const hasSubject = typeof request.subjectId === 'string' && request.subjectId.trim().length > 0;
  const hasDeviceId = typeof request.deviceId === 'string' && request.deviceId.trim().length > 0;
  const hasMethod = typeof request.method === 'string' && request.method.trim().length > 0;
  const hasRoute = (typeof request.route === 'string' && request.route.trim().length > 0)
    || (typeof request.path === 'string' && request.path.trim().length > 0);

  if (!hasSubject || !hasDeviceId || !hasMethod || !hasRoute) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'starter_not_ready',
      ruleIds: [RULE_IDS[0]],
    };
  }

  return {
    schema: 'aleph.decision.v1',
    requestId: request.requestId,
    decision: 'allow',
    reasonCode: 'approved',
    ruleIds: ['device_registered'],
  };
}
