// Gateway privado do Diagnóstico SES-TO + Projeto 100 dias v2.0
// Autenticação e autorização no SERVIDOR. Sem dependências externas (Node >= 18).
// Credenciais: nunca no código. Variável USERS_JSON = {"<sha256 do usuário normalizado>":{"s":"<salt b64>","h":"<scrypt b64>"}}
// gerada por hash-user.js na máquina do operador. Nenhum nome de usuário ou senha é gravado em claro.
'use strict';
const http = require('http'), crypto = require('crypto'), fs = require('fs'), path = require('path'), qs = require('querystring');

const PORT = +process.env.PORT || 8080;
const ROOT = path.resolve(process.env.PRIVATE_DIR || path.join(__dirname, 'private'));
const SECURE = process.env.COOKIE_SECURE !== '0';          // só desligar em teste local (http://localhost)
const IDLE_MS = 60 * 60e3, MAX_MS = 8 * 60 * 60e3;          // 1 h inativo / 8 h máximo
const SCRYPT = { N: 16384, r: 8, p: 1 };
let USERS;
try { USERS = JSON.parse(process.env.USERS_JSON || ''); } catch { USERS = null; }
if (!USERS || !Object.keys(USERS).length) { console.error('USERS_JSON ausente: o servidor não inicia sem usuários.'); process.exit(1); }

const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').trim().toLowerCase();
const ukey = u => crypto.createHash('sha256').update('sesto-gw|' + norm(u)).digest('hex');
const DUMMY = { s: crypto.randomBytes(16).toString('base64'), h: crypto.randomBytes(32).toString('base64') };

function verify(u, p) {                                      // tempo constante: sempre calcula scrypt
  const rec = USERS[ukey(u)] || DUMMY;
  const got = crypto.scryptSync(norm(p), Buffer.from(rec.s, 'base64'), 32, SCRYPT);
  return crypto.timingSafeEqual(got, Buffer.from(rec.h, 'base64')) && rec !== DUMMY;
}

const sessions = new Map();                                  // token -> {t0, last}
const fails = new Map();                                     // ip -> {n, t}
const tooMany = ip => { const f = fails.get(ip); return f && f.n >= 5 && Date.now() - f.t < 15 * 60e3; };
const fail = ip => { const f = fails.get(ip) || { n: 0, t: 0 }; if (Date.now() - f.t > 15 * 60e3) f.n = 0; f.n++; f.t = Date.now(); fails.set(ip, f); };
setInterval(() => { const now = Date.now(); for (const [k, s] of sessions) if (now - s.last > IDLE_MS || now - s.t0 > MAX_MS) sessions.delete(k); }, 60e3).unref();

function session(req) {
  const m = /(?:^|;\s*)sid=([A-Za-z0-9_-]{43})/.exec(req.headers.cookie || ''); if (!m) return null;
  const s = sessions.get(m[1]); const now = Date.now();
  if (!s || now - s.last > IDLE_MS || now - s.t0 > MAX_MS) { sessions.delete(m[1]); return null; }
  s.last = now; return m[1];
}
const cookie = (v, age) => `sid=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${SECURE ? '; Secure' : ''}`;
const HDR = { 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', 'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'no-referrer' };
const send = (res, code, body, extra = {}) => { res.writeHead(code, { ...HDR, 'Content-Type': 'text/html; charset=utf-8', ...extra }); res.end(body); };

const LOGIN = msg => `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Acesso restrito — SES-TO</title>
<style>body{margin:0;font-family:system-ui,sans-serif;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0b1f3a,#13294b 60%,#0e5f63);padding:24px;box-sizing:border-box}
form{width:min(400px,100%);background:#fff;border-radius:18px;padding:30px;display:grid;gap:14px;box-sizing:border-box}h1{margin:0;font-size:24px}p{margin:0;color:#4b5d73}
label{display:grid;gap:6px;font-weight:600;font-size:14px}input{min-height:46px;padding:0 12px;border:1px solid #d9e0e8;border-radius:10px;font-size:16px}
button{min-height:48px;border:0;border-radius:10px;background:#0b1f3a;color:#fff;font-weight:600;font-size:16px}.e{color:#b42318;min-height:20px;font-size:14px}</style></head>
<body><form method="post" action="/login"><h1>Transição SES-TO</h1><p>Acesso restrito à equipe de transição.</p>
<label>Usuário<input name="u" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required></label>
<label>Senha<input name="p" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" required></label>
<div class="e" role="alert">${msg || ''}</div><button>Entrar</button></form></body></html>`;
const GENERIC = 'Não foi possível entrar. Confira os dados e tente novamente.';

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.json': 'application/json' };

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x'), ip = req.socket.remoteAddress;
  res.on('finish', () => console.log(new Date().toISOString(), req.method, url.pathname, res.statusCode)); // sem corpo, sem credenciais

  if (url.pathname === '/login' && req.method === 'GET') return send(res, 200, LOGIN());
  if (url.pathname === '/login' && req.method === 'POST') {
    let body = ''; req.on('data', c => { body += c; if (body.length > 4096) req.destroy(); });
    return req.on('end', () => {
      if (tooMany(ip)) return send(res, 429, LOGIN('Muitas tentativas. Aguarde alguns minutos.'));
      const f = qs.parse(body);
      if (!verify(f.u, f.p)) { fail(ip); return send(res, 401, LOGIN(GENERIC)); }
      fails.delete(ip);
      const tok = crypto.randomBytes(32).toString('base64url'); sessions.set(tok, { t0: Date.now(), last: Date.now() });
      send(res, 303, '', { Location: '/diagnostico/', 'Set-Cookie': cookie(tok, MAX_MS / 1000) });
    });
  }
  if (url.pathname === '/logout') { const s = session(req); if (s) sessions.delete(s); return send(res, 303, '', { Location: '/login', 'Set-Cookie': cookie('', 0) }); }
  if (url.pathname === '/healthz') return send(res, 200, 'ok', { 'Content-Type': 'text/plain' });

  if (!session(req)) return send(res, 303, '', { Location: '/login' });   // nada é servido sem sessão válida
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, '');
  let p = decodeURIComponent(url.pathname); if (p === '/') p = '/diagnostico/'; if (p.endsWith('/')) p += 'index.html';
  const file = path.resolve(ROOT, '.' + p);
  if (!file.startsWith(ROOT + path.sep)) return send(res, 404, 'Não encontrado');
  fs.readFile(file, (e, buf) => e ? send(res, 404, 'Não encontrado')
    : send(res, 200, buf, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' }));
}).listen(PORT, () => console.log('gateway na porta', PORT, '| usuários:', Object.keys(USERS).length));
