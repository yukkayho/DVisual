const crypto = require('crypto');

const ONE_DAY_SEC = 86400;
const MIN_HUMAN_DELAY_MS = 250;
const MAX_TOKEN_AGE_MS = 2 * 60 * 60 * 1000;
const COOKIE_NAME = 'dv_counted';

const SECRET =
  process.env.COUNTER_SECRET ||
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_TOKEN ||
  crypto
    .createHash('sha256')
    .update(process.env.VERCEL_PROJECT_ID || 'dvisual-yukkayho-anti-spam-v1')
    .digest('hex');

const mem =
  globalThis.__dvisualInstallMem ||
  (globalThis.__dvisualInstallMem = {
    count: Math.max(0, parseInt(process.env.BASE_INSTALL_OFFSET || '0', 10) || 0),
    ipCooldown: new Map(),
    usedNonces: new Set()
  });

function b64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromB64url(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64').toString('utf8');
}

function hmacSign(data) {
  return b64url(crypto.createHmac('sha256', SECRET).update(data).digest());
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length > 0) {
    return xff.split(',')[0].trim();
  }
  return (
    req.headers['x-real-ip'] ||
    (req.socket && req.socket.remoteAddress) ||
    'unknown'
  );
}

function hashValue(val) {
  return crypto.createHash('sha256').update(String(val) + '|' + SECRET).digest('hex').slice(0, 24);
}

function issueChallengeToken(ua) {
  const payload = b64url(
    JSON.stringify({
      jti: crypto.randomBytes(10).toString('hex'),
      iat: Date.now(),
      ua: hashValue(ua || '')
    })
  );
  return `${payload}.${hmacSign(payload)}`;
}

function verifyChallengeToken(token, ua) {
  if (typeof token !== 'string') return { ok: false, reason: 'missing_token' };
  const parts = token.split('.');
  if (parts.length !== 2) return { ok: false, reason: 'bad_format' };
  const [payloadB64, sig] = parts;
  if (!safeEqual(hmacSign(payloadB64), sig)) return { ok: false, reason: 'bad_sig' };

  let data;
  try {
    data = JSON.parse(fromB64url(payloadB64));
  } catch {
    return { ok: false, reason: 'bad_json' };
  }

  if (!data || typeof data.jti !== 'string' || typeof data.iat !== 'number') {
    return { ok: false, reason: 'bad_claims' };
  }

  const age = Date.now() - data.iat;
  if (age < MIN_HUMAN_DELAY_MS) return { ok: false, reason: 'too_fast' };
  if (age > MAX_TOKEN_AGE_MS) return { ok: false, reason: 'expired' };
  if (!safeEqual(data.ua, hashValue(ua || ''))) return { ok: false, reason: 'ua_mismatch' };
  if (mem.usedNonces.has(data.jti)) return { ok: false, reason: 'replayed' };

  return { ok: true, jti: data.jti };
}

function verifyCountedCookie(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const raw = cookies[COOKIE_NAME];
  if (!raw) return false;
  const parts = raw.split('.');
  if (parts.length !== 2) return false;
  const [stamp, sig] = parts;
  if (!safeEqual(hmacSign('counted:' + stamp), sig)) return false;
  const ts = parseInt(stamp, 10);
  if (!Number.isFinite(ts)) return false;
  return Date.now() - ts < ONE_DAY_SEC * 1000;
}

function buildCountedCookie(req) {
  const stamp = String(Date.now());
  const sig = hmacSign('counted:' + stamp);
  const proto = req.headers['x-forwarded-proto'] || '';
  const isHttps = proto.includes('https');
  return `${COOKIE_NAME}=${encodeURIComponent(stamp + '.' + sig)}; Path=/; Max-Age=${ONE_DAY_SEC}; HttpOnly; SameSite=Lax${isHttps ? '; Secure' : ''}`;
}

function isSameOriginBrowserRequest(req) {
  const host = (req.headers['x-forwarded-host'] || req.headers.host || '').toLowerCase();
  const sfs = (req.headers['sec-fetch-site'] || '').toLowerCase();
  if (sfs && sfs !== 'same-origin' && sfs !== 'none') return false;

  const origin = req.headers.origin;
  if (origin) {
    try {
      const u = new URL(origin);
      if (host && u.host.toLowerCase() !== host) return false;
    } catch {
      return false;
    }
  } else {
    const referer = req.headers.referer;
    if (referer && host) {
      try {
        const u = new URL(referer);
        if (u.host.toLowerCase() !== host) return false;
      } catch {
        return false;
      }
    }
  }
  return true;
}

function getRedisConfig() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url && token) return { url: url.replace(/\/+$/, ''), token };
  return null;
}

async function redisCommand(cfg, args) {
  const resp = await fetch(cfg.url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${cfg.token}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(args)
  });
  if (!resp.ok) throw new Error('Redis HTTP ' + resp.status);
  const data = await resp.json();
  return data.result;
}

function pruneMemMaps() {
  const now = Date.now();
  if (mem.ipCooldown.size > 5000) {
    for (const [k, exp] of mem.ipCooldown.entries()) {
      if (exp <= now) mem.ipCooldown.delete(k);
    }
  }
  if (mem.usedNonces.size > 5000) {
    mem.usedNonces.clear();
  }
}

async function readCount(cfg, ipHash) {
  const offset = Math.max(0, parseInt(process.env.BASE_INSTALL_OFFSET || '0', 10) || 0);
  if (cfg) {
    const raw = await redisCommand(cfg, ['GET', 'dvisual:installs']);
    const val = Math.max(0, parseInt(raw || '0', 10) || 0);
    const cd = await redisCommand(cfg, ['EXISTS', `dvisual:cd:${ipHash}`]);
    return { count: offset + val, ipBlocked: Boolean(cd), persistent: true };
  }
  const exp = mem.ipCooldown.get(ipHash) || 0;
  return { count: mem.count, ipBlocked: exp > Date.now(), persistent: false };
}

async function tryIncrementCount(cfg, ipHash) {
  const offset = Math.max(0, parseInt(process.env.BASE_INSTALL_OFFSET || '0', 10) || 0);
  if (cfg) {
    const lockRes = await redisCommand(cfg, ['SET', `dvisual:cd:${ipHash}`, '1', 'EX', ONE_DAY_SEC, 'NX']);
    if (lockRes !== 'OK') {
      const raw = await redisCommand(cfg, ['GET', 'dvisual:installs']);
      return { count: offset + (parseInt(raw || '0', 10) || 0), counted: false, reason: 'cooldown', persistent: true };
    }
    const nextVal = await redisCommand(cfg, ['INCR', 'dvisual:installs']);
    return { count: offset + (parseInt(nextVal || '0', 10) || 0), counted: true, persistent: true };
  }

  pruneMemMaps();
  const now = Date.now();
  const exp = mem.ipCooldown.get(ipHash) || 0;
  if (exp > now) {
    return { count: mem.count, counted: false, reason: 'cooldown', persistent: false };
  }
  mem.ipCooldown.set(ipHash, now + ONE_DAY_SEC * 1000);
  mem.count += 1;
  return { count: mem.count, counted: true, persistent: false };
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return await new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 4096) raw = raw.slice(0, 4096);
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  const cfg = getRedisConfig();
  const ua = req.headers['user-agent'] || '';
  const ipHash = hashValue(getClientIp(req));
  const cookieCounted = verifyCountedCookie(req);

  try {
    if (req.method === 'GET') {
      const state = await readCount(cfg, ipHash);
      const alreadyCounted = cookieCounted || state.ipBlocked;
      const token = alreadyCounted ? null : issueChallengeToken(ua);
      return res.status(200).json({
        count: state.count,
        alreadyCounted,
        token,
        persistent: state.persistent
      });
    }

    if (req.method === 'POST') {
      if (!isSameOriginBrowserRequest(req)) {
        return res.status(403).json({ error: 'forbidden_origin' });
      }

      if (cookieCounted) {
        const state = await readCount(cfg, ipHash);
        return res.status(200).json({ count: state.count, counted: false, reason: 'cookie', persistent: state.persistent });
      }

      const body = await readJsonBody(req);
      const check = verifyChallengeToken(body.token, ua);
      if (!check.ok) {
        const state = await readCount(cfg, ipHash);
        return res.status(403).json({ count: state.count, counted: false, reason: check.reason, persistent: state.persistent });
      }

      mem.usedNonces.add(check.jti);
      const result = await tryIncrementCount(cfg, ipHash);
      res.setHeader('Set-Cookie', buildCountedCookie(req));
      return res.status(200).json(result);
    }

    return res.status(405).json({ error: 'method_not_allowed' });
  } catch (err) {
    return res.status(500).json({ error: 'counter_error' });
  }
};
