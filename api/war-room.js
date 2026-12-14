import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLoginVerifier } from '../src/verify-login.mjs';
import { buildWarRoomReport } from '../src/war-room.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));

function resolveDefaultRootDir() {
  if (existsSync(join(process.cwd(), 'recovery'))) return process.cwd();
  return fileURLToPath(new URL('..', import.meta.url));
}

let cachedVerifier = null;
function getVerifier() {
  if (!cachedVerifier) {
    cachedVerifier = createLoginVerifier({
      config,
      supabaseSecretKey: (process.env.SUPABASE_SECRET_KEY || '').trim(),
    });
  }
  return cachedVerifier;
}

export function createWarRoomHandler({
  rootDir = resolveDefaultRootDir(),
  verifyAuth = null,
} = {}) {
  return async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Resource-Zone', 'warroom');

    if (req.method !== 'GET' && req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ error: 'Method Not Allowed', reason: 'method_not_allowed' });
    }

    let liveUser = null;
    const rawAuth = typeof req.headers?.authorization === 'string' ? req.headers.authorization : '';
    if (rawAuth) {
      try {
        const verifier = verifyAuth || getVerifier();
        liveUser = await verifier(rawAuth);
      } catch {
        liveUser = null;
      }
    }

    try {
      const report = await buildWarRoomReport({
        rootDir,
        liveUser,
        liveAuthHeader: liveUser ? rawAuth : '',
      });
      return res.status(200).json(report);
    } catch (error) {
      return res.status(500).json({
        error: '탈환 작전실 실측 보고서를 생성하지 못했습니다.',
        reason: 'warroom_report_failed',
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  };
}

export default createWarRoomHandler();
