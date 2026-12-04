/* ============================================================
   Worker do Painel de Manutenção Âmbar Energia
   - Serve o painel estático (index.html) para tudo que não é /api/*
   - Expõe API REST simples sobre D1 para Planos de Ação e Análises
     de Falha, para que fiquem salvos online e compartilhados entre
     todos os usuários autenticados.
   - Expõe também /api/os (relação de Ordens de Serviço): guarda as
     colunas originais da planilha (sem nenhum campo calculado — o
     cálculo continua 100% no navegador, como sempre), para que o
     assistente possa atualizar a base direto por este Worker, sem
     passar por upload manual de Excel nem por novo deploy do painel.
   - Login: autenticação própria contra o Microsoft Entra ID da
     Âmbar (OAuth2 Authorization Code), sem depender do Cloudflare
     Access — elimina o limite de "seats" do Access. Ver rotas
     /auth/login, /auth/callback e /auth/logout mais abaixo.
   ============================================================ */

const TABLES = { analyses: 'analyses', actions: 'actions' };

/* Liga/desliga a exigência de sessão própria via Entra ID. Enquanto estiver
   false, o login próprio (rotas /auth/login, /auth/callback, /auth/logout e
   o cookie de sessão) continua existindo no código, mas NENHUMA rota passa
   a exigi-lo — volta a valer só o Cloudflare Access na frente da zona, como
   antes de 02/12/2026. Ligar de novo (true) só depois de desativar o
   Cloudflare Access de vez, para não empilhar os dois logins (pedido do
   usuário em 03/12/2026, no dia seguinte à primeira publicação). */
const ENTRA_LOGIN_ATIVO = false;

/* Único e-mail autorizado a enviar/excluir Documentos Corporativos.
   Qualquer outro usuário autenticado só pode listar/baixar. */
const DOCS_ADMIN_EMAIL = 'cesar.silva@ambarenergia.com.br';

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function userEmail(request) {
  // Preenchido pelo próprio Worker depois de validar o login no Entra ID
  // (ver requireSession, mais abaixo). O cabeçalho do Cloudflare Access
  // fica como fallback só durante a transição, enquanto o Access ainda
  // não tiver sido desativado na zona.
  return (
    request.headers.get('X-Verified-Email') ||
    request.headers.get('Cf-Access-Authenticated-User-Email') ||
    'desconhecido'
  );
}

/* ------------------------------------------------------------
   Login próprio via Microsoft Entra ID (OAuth2 Authorization Code)
   ------------------------------------------------------------

   Três rotas:
     GET /auth/login     -> redireciona para a tela de login da Microsoft
     GET /auth/callback   -> recebe o "code", troca por tokens, valida o
                             id_token e cria a sessão (cookie assinado)
     GET /auth/logout     -> apaga a sessão local

   Antes de usar, é preciso configurar 4 secrets no Worker (Settings ->
   Variables and Secrets, ou `wrangler secret put <nome>`):
     ENTRA_TENANT_ID      - "Directory (tenant) ID" do App Registration
     ENTRA_CLIENT_ID      - "Application (client) ID" do App Registration
     ENTRA_CLIENT_SECRET  - o valor do Client secret gerado no Entra
     SESSION_SECRET       - qualquer string longa e aleatória, só para
                             assinar o cookie de sessão deste Worker
                             (gere uma nova, não reaproveite o IMPORT_KEY)

   E é preciso adicionar, no App Registration do Entra, em
   "Autenticação" -> "URIs de redirecionamento" (plataforma Web):
     https://<seu-domínio>/auth/callback
   (o mesmo domínio onde o painel estiver publicado).
   ------------------------------------------------------------ */

const SESSION_COOKIE = 'ambar_session';
const STATE_COOKIE = 'ambar_oauth_state';
const SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 horas

function b64urlEncode(bytes) {
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecodeToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const str = atob(s);
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i);
  return bytes;
}
function textToBytes(s) {
  return new TextEncoder().encode(s);
}
function bytesToText(b) {
  return new TextDecoder().decode(b);
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw', textToBytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']
  );
}

async function signSession(payloadObj, secret) {
  const payload = b64urlEncode(textToBytes(JSON.stringify(payloadObj)));
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, textToBytes(payload));
  const sigB64 = b64urlEncode(new Uint8Array(sig));
  return `${payload}.${sigB64}`;
}

async function verifySession(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [payload, sigB64] = token.split('.');
  const key = await hmacKey(secret);
  const sig = b64urlDecodeToBytes(sigB64);
  const ok = await crypto.subtle.verify('HMAC', key, sig, textToBytes(payload));
  if (!ok) return null;
  let obj;
  try {
    obj = JSON.parse(bytesToText(b64urlDecodeToBytes(payload)));
  } catch (e) {
    return null;
  }
  if (!obj || !obj.exp || obj.exp < Math.floor(Date.now() / 1000)) return null;
  return obj;
}

function parseCookies(request) {
  const header = request.headers.get('Cookie') || '';
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function setCookieHeader(name, value, { maxAge, path = '/' } = {}) {
  let c = `${name}=${value}; Path=${path}; HttpOnly; Secure; SameSite=Lax`;
  if (maxAge !== undefined) c += `; Max-Age=${maxAge}`;
  return c;
}

function clearCookieHeader(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

// Cache do JWKS dentro do mesmo isolate (processo do Worker), para não
// buscar a cada login - as chaves da Microsoft mudam raramente.
let jwksCache = { keys: null, fetchedAt: 0 };

async function getJwks(tenantId) {
  const now = Date.now();
  if (jwksCache.keys && now - jwksCache.fetchedAt < 60 * 60 * 1000) return jwksCache.keys;
  const resp = await fetch(`https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`);
  if (!resp.ok) throw new Error('Não consegui buscar as chaves públicas do Entra ID.');
  const data = await resp.json();
  jwksCache = { keys: data.keys, fetchedAt: now };
  return data.keys;
}

async function verifyIdToken(idToken, env) {
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('id_token mal formado.');
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(bytesToText(b64urlDecodeToBytes(headerB64)));
  const payload = JSON.parse(bytesToText(b64urlDecodeToBytes(payloadB64)));

  if (header.alg !== 'RS256') throw new Error('Algoritmo de assinatura inesperado.');

  const keys = await getJwks(env.ENTRA_TENANT_ID);
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error('Chave de assinatura do token não encontrada (kid desconhecido).');

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const signedData = textToBytes(`${headerB64}.${payloadB64}`);
  const signature = b64urlDecodeToBytes(sigB64);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, signature, signedData);
  if (!valid) throw new Error('Assinatura do token inválida.');

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < now) throw new Error('Token expirado.');
  if (payload.aud !== env.ENTRA_CLIENT_ID) throw new Error('Token emitido para outro aplicativo (aud não confere).');
  const expectedIssuer = `https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}/v2.0`;
  if (payload.iss !== expectedIssuer) throw new Error('Emissor do token inesperado (iss não confere).');

  return payload;
}

function safeDest(dest) {
  if (typeof dest !== 'string') return '/';
  if (!dest.startsWith('/') || dest.startsWith('//')) return '/';
  return dest;
}

async function handleAuthLogin(request, env, url) {
  const dest = safeDest(url.searchParams.get('dest') || '/');
  const nonce = crypto.randomUUID();
  const statePayload = b64urlEncode(textToBytes(JSON.stringify({ nonce, dest })));

  const redirectUri = `${url.origin}/auth/callback`;
  const authorizeUrl = new URL(`https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}/oauth2/v2.0/authorize`);
  authorizeUrl.searchParams.set('client_id', env.ENTRA_CLIENT_ID);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('redirect_uri', redirectUri);
  authorizeUrl.searchParams.set('response_mode', 'query');
  authorizeUrl.searchParams.set('scope', 'openid profile email');
  authorizeUrl.searchParams.set('state', statePayload);

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizeUrl.toString(),
      'Set-Cookie': setCookieHeader(STATE_COOKIE, nonce, { maxAge: 600 }),
    },
  });
}

async function handleAuthCallback(request, env, url) {
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const error = url.searchParams.get('error');
  if (error) {
    return new Response('Login cancelado ou recusado pela Microsoft: ' + (url.searchParams.get('error_description') || error), { status: 400 });
  }
  if (!code || !state) {
    return new Response('Requisição de callback inválida (faltou code ou state).', { status: 400 });
  }

  let statePayload;
  try {
    statePayload = JSON.parse(bytesToText(b64urlDecodeToBytes(state)));
  } catch (e) {
    return new Response('Parâmetro state inválido.', { status: 400 });
  }

  const cookies = parseCookies(request);
  if (!cookies[STATE_COOKIE] || cookies[STATE_COOKIE] !== statePayload.nonce) {
    return new Response('State não confere (possível uso indevido ou sessão de login expirada). Tente fazer login novamente.', { status: 400 });
  }

  const redirectUri = `${url.origin}/auth/callback`;
  const tokenResp = await fetch(`https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}/oauth2/v2.0/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.ENTRA_CLIENT_ID,
      client_secret: env.ENTRA_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      scope: 'openid profile email',
    }),
  });
  const tokenData = await tokenResp.json();
  if (!tokenResp.ok || !tokenData.id_token) {
    return new Response('Falha ao trocar o código por token: ' + JSON.stringify(tokenData), { status: 400 });
  }

  let claims;
  try {
    claims = await verifyIdToken(tokenData.id_token, env);
  } catch (e) {
    return new Response('Token de login inválido: ' + (e && e.message || e), { status: 401 });
  }

  const email = (claims.email || claims.preferred_username || '').toLowerCase();
  if (!email) {
    return new Response('O token do Entra ID não trouxe um e-mail utilizável.', { status: 400 });
  }

  const now = Math.floor(Date.now() / 1000);
  const session = await signSession({ email, name: claims.name || '', exp: now + SESSION_TTL_SECONDS }, env.SESSION_SECRET);

  return new Response(null, {
    status: 302,
    headers: {
      Location: safeDest(statePayload.dest),
      'Set-Cookie': setCookieHeader(SESSION_COOKIE, session, { maxAge: SESSION_TTL_SECONDS }),
      // Some proxies/browsers precisam de headers separados para apagar o state;
      // como só suportamos um Set-Cookie por resposta aqui, isso é aceitável:
      // o cookie de state expira sozinho em 10 minutos.
    },
  });
}

async function handleAuthLogout(request, env, url) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: '/auth/login',
      'Set-Cookie': clearCookieHeader(SESSION_COOKIE),
    },
  });
}

// Caminhos que não exigem sessão válida (o próprio fluxo de login).
const PUBLIC_PATHS = new Set(['/auth/login', '/auth/callback', '/auth/logout']);

async function requireSession(request, env, url) {
  if (PUBLIC_PATHS.has(url.pathname)) return null; // sem checagem, segue
  const cookies = parseCookies(request);
  const token = cookies[SESSION_COOKIE];
  const session = token ? await verifySession(token, env.SESSION_SECRET) : null;
  if (!session) {
    const dest = url.pathname + url.search;
    const loginUrl = new URL('/auth/login', url.origin);
    loginUrl.searchParams.set('dest', dest);
    return new Response(null, { status: 302, headers: { Location: loginUrl.toString() } });
  }
  return session; // { email, name, exp }
}

/* ------------------------------------------------------------ */

async function listRecords(env, table) {
  const { results } = await env.DB.prepare(
    `SELECT id, data, created_by, updated_by, created_at, updated_at FROM ${table} ORDER BY updated_at DESC`
  ).all();
  return results.map(r => ({ ...JSON.parse(r.data), _createdBy: r.created_by, _updatedBy: r.updated_by, _createdAt: r.created_at, _updatedAt: r.updated_at }));
}

async function upsertRecord(env, table, record, email) {
  if (!record || !record.id) throw new Error('Registro sem id.');
  const now = new Date().toISOString();
  const existing = await env.DB.prepare(`SELECT created_by, created_at FROM ${table} WHERE id = ?`).bind(record.id).first();
  const createdBy = existing ? existing.created_by : email;
  const createdAt = existing ? existing.created_at : now;
  await env.DB.prepare(
    `INSERT INTO ${table} (id, data, created_by, updated_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_by=excluded.updated_by, updated_at=excluded.updated_at`
  ).bind(record.id, JSON.stringify(record), createdBy, email, createdAt, now).run();
  return { id: record.id, _createdBy: createdBy, _updatedBy: email, _createdAt: createdAt, _updatedAt: now };
}

async function deleteRecord(env, table, id) {
  await env.DB.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(id).run();
}

async function handleApi(request, env, url) {
  const parts = url.pathname.split('/').filter(Boolean); // ['api','analyses', maybe id]
  const resource = parts[1];
  const id = parts[2];
  if (!TABLES[resource]) return json({ error: 'Recurso não encontrado.' }, 404);
  const table = TABLES[resource];
  const email = userEmail(request);

  try {
    if (request.method === 'GET') {
      const data = await listRecords(env, table);
      return json({ items: data });
    }
    if (request.method === 'POST' || request.method === 'PUT') {
      const body = await request.json();
      const saved = await upsertRecord(env, table, body, email);
      return json(saved);
    }
    if (request.method === 'DELETE') {
      if (!id) return json({ error: 'Id ausente.' }, 400);
      await deleteRecord(env, table, id);
      return json({ ok: true });
    }
    return json({ error: 'Método não suportado.' }, 405);
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

/* ------------------------------------------------------------
   Relação de Ordens de Serviço: cada linha fica guardada como
   um JSON com as colunas originais da planilha (as mesmas 56
   colunas "Grupo | Subcampo" que o painel já sabe ler), em
   `os_relacao.data`. Nenhum campo calculado é salvo aqui — classe,
   situação, criticidade, variação de prazo, execução reativa,
   origem etc. continuam sendo calculados no navegador, pela mesma
   lógica (buildPayloadFromWorkbook) de sempre.

   Protegido por uma chave de importação própria (cabeçalho
   X-Import-Key, comparado com o secret IMPORT_KEY do Worker),
   independente do login da aplicação — para permitir que a
   importação seja feita por automação (o assistente, por este
   Worker).
   ------------------------------------------------------------ */
async function handleOsImport(request, env, url) {
  const key = request.headers.get('X-Import-Key');
  if (!env.IMPORT_KEY || !key || key !== env.IMPORT_KEY) {
    return json({ error: 'Não autorizado.' }, 401);
  }

  let rows;
  try {
    rows = await request.json();
  } catch (e) {
    return json({ error: 'JSON inválido no corpo da requisição.' }, 400);
  }
  if (!Array.isArray(rows)) {
    return json({ error: 'Esperado um array de registros (cada um é um objeto com as colunas da planilha).' }, 400);
  }

  const now = new Date().toISOString();
  try {
    const isFirst = url.searchParams.get('first') === '1';
    if (isFirst) {
      await env.DB.prepare('DELETE FROM os_relacao').run();
      let cursor = undefined;
      do {
        const listed = await env.DOCS_BUCKET.list({ prefix: OS_CACHE_PREFIX, cursor });
        if (listed.objects.length) {
          await env.DOCS_BUCKET.delete(listed.objects.map(o => o.key));
        }
        cursor = listed.truncated ? listed.cursor : undefined;
      } while (cursor);
    }

    const CHUNK = 200;
    let inserted = 0;
    for (let i = 0; i < rows.length; i += CHUNK) {
      const slice = rows.slice(i, i + CHUNK);
      const stmts = slice.map(r =>
        env.DB.prepare('INSERT INTO os_relacao (data, updated_at) VALUES (?, ?)').bind(JSON.stringify(r), now)
      );
      await env.DB.batch(stmts);
      inserted += slice.length;
    }
    return json({ ok: true, inserted, updated_at: now });
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

const OS_PAGE_SIZE = 1000;
const OS_CACHE_PREFIX = 'os-cache/';

async function handleOsList(env, url) {
  try {
    const pageParam = url.searchParams.get('page');
    if (pageParam !== null) {
      const page = Math.max(parseInt(pageParam, 10) || 0, 0);
      const obj = await env.DOCS_BUCKET.get(OS_CACHE_PREFIX + 'page-' + page + '.json');
      if (obj) {
        return new Response(obj.body, { headers: { 'content-type': 'application/json; charset=utf-8' } });
      }
      return json({ columns: [], rows: [], updated_at: null, total: null, offset: page * OS_PAGE_SIZE, limit: OS_PAGE_SIZE, returned: 0 });
    }

    const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '1000', 10) || 1000, 1), 4000);
    const offset = Math.max(parseInt(url.searchParams.get('offset') || '0', 10) || 0, 0);

    const { results } = await env.DB.prepare('SELECT data, updated_at FROM os_relacao ORDER BY id LIMIT ? OFFSET ?').bind(limit, offset).all();

    const colSet = new Set();
    const parsed = results.map(r => JSON.parse(r.data));
    for (const obj of parsed) for (const k of Object.keys(obj)) colSet.add(k);
    const columns = [...colSet];
    const rows = parsed.map(obj => columns.map(c => (c in obj ? obj[c] : null)));
    const updatedAt = results.length ? results[results.length - 1].updated_at : null;

    let total = null;
    if (offset === 0) {
      const countRow = await env.DB.prepare('SELECT COUNT(*) as n FROM os_relacao').first();
      total = countRow ? countRow.n : rows.length;
    }

    return json({ columns, rows, updated_at: updatedAt, total, offset, limit, returned: rows.length });
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

async function handleOsBuildPage(request, env, url) {
  const key = request.headers.get('X-Import-Key');
  if (!env.IMPORT_KEY || !key || key !== env.IMPORT_KEY) {
    return json({ error: 'Não autorizado.' }, 401);
  }
  try {
    const page = Math.max(parseInt(url.searchParams.get('page') || '0', 10) || 0, 0);
    const offset = page * OS_PAGE_SIZE;

    const { results } = await env.DB.prepare('SELECT data, updated_at FROM os_relacao ORDER BY id LIMIT ? OFFSET ?').bind(OS_PAGE_SIZE, offset).all();

    const colSet = new Set();
    const parsed = results.map(r => JSON.parse(r.data));
    for (const obj of parsed) for (const k of Object.keys(obj)) colSet.add(k);
    const columns = [...colSet];
    const rows = parsed.map(obj => columns.map(c => (c in obj ? obj[c] : null)));
    const updatedAt = results.length ? results[results.length - 1].updated_at : new Date().toISOString();

    const totalParam = url.searchParams.get('total');
    let total = totalParam !== null ? (parseInt(totalParam, 10) || null) : null;
    if (total === null && page === 0) {
      const countRow = await env.DB.prepare('SELECT COUNT(*) as n FROM os_relacao').first();
      total = countRow ? countRow.n : rows.length;
    }

    const body = JSON.stringify({ columns, rows, updated_at: updatedAt, total, offset, limit: OS_PAGE_SIZE, returned: rows.length });

    await env.DOCS_BUCKET.put(OS_CACHE_PREFIX + 'page-' + page + '.json', body, {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    });

    return json({ ok: true, page, rows: rows.length, total, hasMore: rows.length === OS_PAGE_SIZE });
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

/* ------------------------------------------------------------
   Controle de Apropriação de Horas: cada apontamento (colaborador x OS x
   dia) fica guardado como uma linha em `horas_apontamento`, com os nomes
   já resolvidos (usina, colaborador, equipamento, serviço etc.), em vez
   de embutido como JSON comprimido dentro do index.html — o arquivo
   estático já bateu no limite de 25 MiB da Cloudflare uma vez (03/12/2026)
   e só tende a crescer conforme mais usinas forem enviadas. A tela
   "Controle de Apropriação de Horas" busca os dados daqui pela mesma
   lógica de paginação usada para a relação de OS (buildPayloadFromApi).

   Protegido pela mesma chave de importação do /api/os/import (cabeçalho
   X-Import-Key, secret IMPORT_KEY do Worker).

   POST /api/horas/import?usina=<nome>   -> apaga e reimporta só essa usina
   POST /api/horas/import?first=1        -> apaga tudo e reimporta do zero
   GET  /api/horas?offset=&limit=        -> página de linhas (formato colunar)
   ------------------------------------------------------------ */
const HORAS_COLUMNS = [
  'usina', 'colaborador', 'os_codigo', 'dia_abs', 'classe', 'especialidade',
  'grupo_equipamento', 'equipamento', 'servico', 'min_apontado', 'min_programado',
  'situacao', 'arquivo', 'hora_ini_min', 'hora_fim_min',
];

async function handleHorasImport(request, env, url) {
  const key = request.headers.get('X-Import-Key');
  if (!env.IMPORT_KEY || !key || key !== env.IMPORT_KEY) {
    return json({ error: 'Não autorizado.' }, 401);
  }

  let rows;
  try {
    rows = await request.json();
  } catch (e) {
    return json({ error: 'JSON inválido no corpo da requisição.' }, 400);
  }
  if (!Array.isArray(rows)) {
    return json({ error: 'Esperado um array de registros (um objeto por apontamento, com as colunas de HORAS_COLUMNS).' }, 400);
  }

  const now = new Date().toISOString();
  try {
    const isFirst = url.searchParams.get('first') === '1';
    const usina = url.searchParams.get('usina');
    if (isFirst) {
      await env.DB.prepare('DELETE FROM horas_apontamento').run();
    } else if (usina) {
      await env.DB.prepare('DELETE FROM horas_apontamento WHERE usina = ?').bind(usina).run();
    }

    const CHUNK = 200;
    let inserted = 0;
    for (let i = 0; i < rows.length; i += CHUNK) {
      const slice = rows.slice(i, i + CHUNK);
      const stmts = slice.map(r => {
        const vals = HORAS_COLUMNS.map(c => (r[c] === undefined ? null : r[c]));
        vals.push(now);
        return env.DB.prepare(
          `INSERT INTO horas_apontamento (${HORAS_COLUMNS.join(',')}, updated_at) VALUES (${HORAS_COLUMNS.map(() => '?').join(',')}, ?)`
        ).bind(...vals);
      });
      await env.DB.batch(stmts);
      inserted += slice.length;
    }
    return json({ ok: true, inserted, updated_at: now });
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

const HORAS_PAGE_SIZE = 5000;

async function handleHorasList(env, url) {
  try {
    const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || String(HORAS_PAGE_SIZE), 10) || HORAS_PAGE_SIZE, 1), 20000);
    const offset = Math.max(parseInt(url.searchParams.get('offset') || '0', 10) || 0, 0);

    const { results } = await env.DB.prepare(
      `SELECT ${HORAS_COLUMNS.join(',')}, updated_at FROM horas_apontamento ORDER BY id LIMIT ? OFFSET ?`
    ).bind(limit, offset).all();

    const rows = results.map(r => HORAS_COLUMNS.map(c => (r[c] === undefined ? null : r[c])));
    const updatedAt = results.length ? results[results.length - 1].updated_at : null;

    let total = null;
    if (offset === 0) {
      const countRow = await env.DB.prepare('SELECT COUNT(*) as n FROM horas_apontamento').first();
      total = countRow ? countRow.n : rows.length;
    }

    return json({ columns: HORAS_COLUMNS, rows, updated_at: updatedAt, total, offset, limit, returned: rows.length });
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

/* ------------------------------------------------------------
   Documentos Corporativos: metadados no D1 (tabela "docs"),
   conteúdo binário no R2 (bucket DOCS_BUCKET). Evita embutir
   arquivos em base64 dentro do HTML estático do painel.
   ------------------------------------------------------------ */
async function handleDocsApi(request, env, url, id, sub) {
  const email = userEmail(request);
  const isAdmin = email.toLowerCase() === DOCS_ADMIN_EMAIL.toLowerCase();
  try {
    if ((request.method === 'POST' || request.method === 'DELETE' || request.method === 'PUT') && !isAdmin) {
      return json({ error: 'Somente o administrador pode enviar, editar ou excluir documentos.' }, 403);
    }
    if (request.method === 'GET' && !id) {
      const { results } = await env.DB.prepare(
        `SELECT id, name, category, size, content_type, created_by, created_at FROM docs ORDER BY created_at DESC`
      ).all();
      return json({ items: results });
    }

    if (request.method === 'GET' && id && sub === 'download') {
      const meta = await env.DB.prepare(`SELECT * FROM docs WHERE id = ?`).bind(id).first();
      if (!meta) return json({ error: 'Documento não encontrado.' }, 404);
      const obj = await env.DOCS_BUCKET.get(meta.r2_key);
      if (!obj) return json({ error: 'Arquivo não encontrado no armazenamento.' }, 404);
      const safeName = String(meta.name || 'documento').replace(/"/g, '');
      return new Response(obj.body, {
        headers: {
          'content-type': meta.content_type || 'application/octet-stream',
          'content-disposition': `attachment; filename="${safeName}"`,
        },
      });
    }

    if (request.method === 'POST' && !id) {
      const form = await request.formData();
      const file = form.get('file');
      const docId = form.get('id');
      const category = form.get('category') || '';
      if (!file || !docId) return json({ error: 'Dados incompletos.' }, 400);
      const r2Key = 'docs/' + docId;
      const buf = await file.arrayBuffer();
      await env.DOCS_BUCKET.put(r2Key, buf, { httpMetadata: { contentType: file.type || 'application/octet-stream' } });
      const now = new Date().toISOString();
      await env.DB.prepare(
        `INSERT INTO docs (id, name, category, size, content_type, r2_key, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)`
      ).bind(docId, file.name, category, file.size, file.type || '', r2Key, email, now).run();
      return json({ id: docId, name: file.name, category, size: file.size, content_type: file.type || '', created_by: email, created_at: now });
    }

    if (request.method === 'PUT' && id) {
      const body = await request.json();
      const meta = await env.DB.prepare(`SELECT id FROM docs WHERE id = ?`).bind(id).first();
      if (!meta) return json({ error: 'Documento não encontrado.' }, 404);
      await env.DB.prepare(`UPDATE docs SET name = ?, category = ? WHERE id = ?`)
        .bind(body.name, body.category || '', id).run();
      return json({ ok: true, id, name: body.name, category: body.category || '' });
    }

    if (request.method === 'DELETE' && id) {
      const meta = await env.DB.prepare(`SELECT r2_key FROM docs WHERE id = ?`).bind(id).first();
      if (meta) {
        await env.DOCS_BUCKET.delete(meta.r2_key);
        await env.DB.prepare(`DELETE FROM docs WHERE id = ?`).bind(id).run();
      }
      return json({ ok: true });
    }

    return json({ error: 'Método não suportado.' }, 405);
  } catch (err) {
    return json({ error: String(err && err.message || err) }, 500);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/auth/login') return handleAuthLogin(request, env, url);
    if (url.pathname === '/auth/callback') return handleAuthCallback(request, env, url);
    if (url.pathname === '/auth/logout') return handleAuthLogout(request, env, url);

    // As rotas de importação/pré-renderização de OS usam sua própria
    // chave (X-Import-Key) e continuam acessíveis por automação, sem
    // exigir sessão de login de usuário. Com ENTRA_LOGIN_ATIVO=false, nenhuma
    // rota exige sessão própria: só o Cloudflare Access na frente da zona.
    const bypassSession = !ENTRA_LOGIN_ATIVO || url.pathname === '/api/os/import' || url.pathname === '/api/os/build-page' || url.pathname === '/api/horas/import';

    if (!bypassSession) {
      const sessionOrRedirect = await requireSession(request, env, url);
      if (sessionOrRedirect instanceof Response) return sessionOrRedirect;
      if (sessionOrRedirect) {
        // Repassa o e-mail validado para os handlers via cabeçalho interno.
        const headers = new Headers(request.headers);
        headers.set('X-Verified-Email', sessionOrRedirect.email);
        request = new Request(request, { headers });
      }
    }

    if (url.pathname === '/api/me') {
      const email = userEmail(request);
      return json({ email, isDocsAdmin: email.toLowerCase() === DOCS_ADMIN_EMAIL.toLowerCase() });
    }
    if (url.pathname === '/api/os/import' && request.method === 'POST') {
      return handleOsImport(request, env, url);
    }
    if (url.pathname === '/api/os' && request.method === 'GET') {
      return handleOsList(env, url);
    }
    if (url.pathname === '/api/os/build-page' && request.method === 'POST') {
      return handleOsBuildPage(request, env, url);
    }
    if (url.pathname === '/api/horas/import' && request.method === 'POST') {
      return handleHorasImport(request, env, url);
    }
    if (url.pathname === '/api/horas' && request.method === 'GET') {
      return handleHorasList(env, url);
    }
    if (url.pathname.startsWith('/api/docs')) {
      const parts = url.pathname.split('/').filter(Boolean);
      return handleDocsApi(request, env, url, parts[2], parts[3]);
    }
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env, url);
    }
    return env.ASSETS.fetch(request);
  },
};
