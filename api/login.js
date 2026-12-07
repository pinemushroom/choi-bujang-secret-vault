import { readFileSync } from 'node:fs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));

function authConfig() {
  const baseUrl = (process.env.SUPABASE_URL || config.identityProvider?.issuer || '')
    .replace(/\/auth\/v1\/?$/iu, '')
    .replace(/\/rest\/v1\/?$/iu, '')
    .replace(/\/+$/u, '');
  const secretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();
  const headers = {
    apikey: secretKey,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  if (secretKey.startsWith('eyJ')) {
    headers.Authorization = `Bearer ${secretKey}`;
  }
  return { baseUrl, secretKey, headers };
}

async function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const { baseUrl, secretKey, headers } = authConfig();
  if (!baseUrl || !secretKey) {
    return res.status(500).json({ error: '서버 환경변수가 설정되지 않았습니다.' });
  }

  let payload;
  try {
    payload = await parseBody(req);
  } catch {
    return res.status(400).json({ error: '잘못된 JSON 요청입니다.' });
  }

  const email = typeof payload?.email === 'string' ? payload.email.trim() : '';
  const password = typeof payload?.password === 'string' ? payload.password : '';
  if (!email || !password) {
    return res.status(400).json({ error: '이메일과 비밀번호를 모두 입력해 주세요.' });
  }

  try {
    const response = await fetch(`${baseUrl}/auth/v1/token?grant_type=password`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ email, password }),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok || typeof data?.access_token !== 'string' || !data.access_token) {
      const reason = data?.error_description || data?.msg || data?.message || '이메일 또는 비밀번호가 올바르지 않습니다.';
      return res.status(401).json({ error: reason });
    }

    return res.status(200).json({
      access_token: data.access_token,
      user: {
        id: data.user?.id || '',
        email: data.user?.email || email,
      },
    });
  } catch {
    return res.status(500).json({ error: '로그인 처리 중 서버 오류가 발생했습니다.' });
  }
}
