export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const supabaseUrl = (process.env.SUPABASE_URL || '')
    .replace(/\/rest\/v1\/?$/iu, '')
    .replace(/\/+$/u, '');
  const secretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();

  if (!supabaseUrl || !secretKey) {
    return res.status(500).json({ error: '서버 환경변수가 설정되지 않았습니다.' });
  }

  const headers = {
    apikey: secretKey,
    Accept: 'application/json',
  };
  if (secretKey.startsWith('eyJ')) {
    headers.Authorization = `Bearer ${secretKey}`;
  }

  try {
    const response = await fetch(
      `${supabaseUrl}/rest/v1/memos?select=id,title,content&order=id.asc`,
      { headers }
    );

    if (!response.ok) {
      return res.status(502).json({
        error: `학습용 DB에서 자료를 읽지 못했습니다. (status: ${response.status})`,
      });
    }

    const notes = await response.json();
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({
      sampleMarker: 'SAMPLE_NOTE_1',
      notes: Array.isArray(notes) ? notes : [],
    });
  } catch {
    return res.status(500).json({ error: '자료 조회 중 서버 오류가 발생했습니다.' });
  }
}
