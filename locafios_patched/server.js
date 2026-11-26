import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import crypto from 'node:crypto';
import https from 'node:https';
import path from 'node:path';
import fs from 'node:fs';
// Netlify empacota esta aplicação em CommonJS; import.meta.url pode não existir
// no bundle. O diretório de trabalho é a raiz do deploy tanto local quanto no Netlify.
const __dirname = process.cwd();
const app = express();
// DATABASE_URL permite usar Supabase (ou outro PostgreSQL gerenciado).
// Para Supabase, use a connection string do Session Pooler (porta 5432) com SSL.
const pool = new pg.Pool({
  ...(process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL }
    : {
        host: process.env.INSTANCE_CONNECTION_NAME ? `/cloudsql/${process.env.INSTANCE_CONNECTION_NAME}` : process.env.DB_HOST,
        port: process.env.DB_PORT || 5432,
        database: process.env.DB_NAME,
        user: process.env.DB_USER,
        password: process.env.DB_PASSWORD
      }),
  // Para PostgreSQL gerenciado, valide a cadeia TLS com o certificado CA
  // fornecido pelo provedor. Configure DB_SSL_CA com o PEM completo no Netlify.
  ssl: process.env.DB_SSL === 'false' ? false : {
  rejectUnauthorized: true,
  ...(process.env.DB_SSL_CA
    ? { ca: process.env.DB_SSL_CA.replace(/\\n/g, '\n') }
    : {})
},
  max: Number(process.env.DB_POOL_MAX || (process.env.NETLIFY ? 2 : 5)),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 15000
});
const PgStore = connectPgSimple(session);
const PORT = Number(process.env.PORT || 8080);
const TENANT_ID = process.env.TENANT_ID;
const ENC_KEY = Buffer.from(process.env.CERT_ENCRYPTION_KEY || '', 'base64');
if (!TENANT_ID) throw new Error('TENANT_ID obrigatório.');
if (ENC_KEY.length !== 32) throw new Error('CERT_ENCRYPTION_KEY deve ser uma chave base64 de 32 bytes.');
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET forte obrigatório.');

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '12mb' }));
app.use(session({
  store: new PgStore({ pool, schemaName: 'locafios', tableName: 'user_sessions', createTableIfMissing: false }),
  name: 'locafios.sid',
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 }
}));

function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: 'Autenticação necessária.' });
  next();
}
function requireStateWrite(req, res, next) {
  if (req.session.user?.role === 'Administrador') return next();
  (async () => {
    const { rows } = await pool.query('SELECT app,public_portal FROM locafios.app_state WHERE tenant_id=$1', [TENANT_ID]);
    const before = rows[0]?.app || {};
    const after = req.body?.app || {};
    const map = {
      products:['estoque'], clients:['clientes'], employees:['funcionarios'],
      cars:['carros'], tasks:['tarefas'], finances:['financeiro'],
      orders:['pedidos','pdv','logistica'], laundry_items:['lavanderia'],
      laundry_logs:['lavanderia'], nfses:['empresa'], company_config:['empresa'],
      offers:['ofertas'], publicPortal:['painel_publico']
    };
    const changed = Object.keys(map).filter(key => JSON.stringify(before[key] ?? null) !== JSON.stringify(after[key] ?? null));
    if (req.body?.publicPortal && JSON.stringify(rows[0]?.public_portal ?? null) !== JSON.stringify(req.body.publicPortal) &&
        !req.session.user?.permissions?.painel_publico?.edit) changed.push('publicPortal');
    const allowed = changed.every(key => (map[key] || []).some(tab =>
      req.session.user?.permissions?.[tab]?.edit || req.session.user?.permissions?.[tab]?.add
    ));
    if (!allowed) return res.status(403).json({ error: 'Seu perfil não possui permissão para alterar um ou mais módulos.' });
    next();
  })().catch(next);
}
function requireAdmin(req, res, next) {
  if (req.session.user?.role !== 'Administrador') return res.status(403).json({ error: 'Ação exclusiva do administrador.' });
  next();
}
function requireInventoryWrite(req, res, next) {
  const user=req.session.user;
  if (user?.role === 'Administrador' || user?.permissions?.estoque?.edit || user?.permissions?.estoque?.add) return next();
  return res.status(403).json({ error: 'Seu perfil não pode gerenciar produtos e notas de compra.' });
}
function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  return { ciphertext, iv, tag: cipher.getAuthTag() };
}
function decrypt(row, prefix) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, row[`${prefix}_iv`]);
  decipher.setAuthTag(row[`${prefix}_auth_tag`]);
  return Buffer.concat([decipher.update(row[`${prefix}_ciphertext`]), decipher.final()]);
}
function sanitizePublicPortal(portal) {
  const safe = structuredClone(portal || {});
  if (Array.isArray(safe.clientAccounts)) safe.clientAccounts = safe.clientAccounts.map(({ password, ...account }) => account);
  return safe;
}
function sanitizeApp(appState) {
  const safe = structuredClone(appState || {});
  if (Array.isArray(safe.employees)) safe.employees = safe.employees.map(({ password, ...e }) => e);
  if (Array.isArray(safe.clients)) safe.clients = safe.clients.map(client => ({
    ...client, addresses: (client.addresses || []).map(({ passwords, ...address }) => address)
  }));
  if (safe.company_config) {
    safe.company_config.certificate = null;
    delete safe.company_config.govbr_proxy_url;
  }
  return safe;
}
async function audit(req, action, entityType, entityId, details = {}) {
  await pool.query(
    `INSERT INTO locafios.audit_logs(tenant_id,actor_user_id,action,entity_type,entity_id,ip,user_agent,details)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
    [TENANT_ID, req.session.user?.id || null, action, entityType, entityId, req.ip, req.get('user-agent'), details]
  );
}

app.get('/api/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, database: 'connected' }); }
  catch { res.status(503).json({ ok: false, database: 'unavailable' }); }
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({ error: 'Informe usuário e senha.' });
  const { rows } = await pool.query(
    `SELECT id,employee_legacy_id,full_name,username,role,permissions,password_hash
     FROM locafios.app_users WHERE tenant_id=$1 AND username=lower($2) AND active=true`,
    [TENANT_ID, username.trim()]
  );
  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    await audit(req, 'auth.login_failed', 'user', username).catch(() => {});
    return res.status(401).json({ error: 'Usuário ou senha inválidos.' });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Falha ao iniciar sessão.' });
    req.session.user = {
      id: user.id, legacyId: user.employee_legacy_id, name: user.full_name,
      login: user.username, role: user.role, permissions: user.permissions
    };
    req.session.save(async saveErr => {
      if (saveErr) return res.status(500).json({ error: 'Falha ao salvar sessão.' });
      await pool.query('UPDATE locafios.app_users SET last_login_at=now() WHERE id=$1', [user.id]);
      await audit(req, 'auth.login', 'user', user.id);
      res.json({ user: { id: user.employee_legacy_id || user.id, name: user.full_name, login: user.username, role: user.role, permissions: user.permissions } });
    });
  });
});
app.get('/api/auth/me', (req, res) => req.session.user ? res.json({ user: req.session.user }) : res.status(401).json({ error: 'Não autenticado.' }));
app.post('/api/auth/logout', (req, res) => req.session.destroy(() => {
  res.clearCookie('locafios.sid', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' });
  res.status(204).end();
}));

function publicClientView(row) {
  return { id: row.id, name: row.name, email: row.email, cpf: row.cpf || '',
    phone: row.phone || '', addresses: row.addresses || [], createdAt: row.created_at };
}
app.post('/api/public/auth/register', async (req, res) => {
  const { email, password, name } = req.body || {};
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== 'string' || password.length < 10) {
    return res.status(400).json({ error: 'Informe e-mail válido e senha com pelo menos 10 caracteres.' });
  }
  const hash = await bcrypt.hash(password, 12);
  const displayName = (typeof name === 'string' && name.trim()) ? name.trim() : email.split('@')[0];
  try {
    const { rows } = await pool.query(
      `INSERT INTO locafios.public_accounts(tenant_id,email,name,password_hash)
       VALUES($1,lower($2),$3,$4) RETURNING id,name,email,cpf,phone,addresses,created_at`,
      [TENANT_ID,email,displayName,hash]
    );
    req.session.client = { id: rows[0].id, email: rows[0].email };
    req.session.save(err => err ? res.status(500).json({ error: 'Falha ao iniciar sessão.' }) :
      res.status(201).json({ client: publicClientView(rows[0]) }));
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Este e-mail já possui cadastro.' });
    throw err;
  }
});
app.post('/api/public/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  const { rows } = await pool.query(
    `SELECT id,name,email,cpf,phone,addresses,created_at,password_hash
     FROM locafios.public_accounts WHERE tenant_id=$1 AND email=lower($2) AND active=true`,
    [TENANT_ID, String(email || '')]
  );
  const account = rows[0];
  if (!account || typeof password !== 'string' || !(await bcrypt.compare(password, account.password_hash))) {
    return res.status(401).json({ error: 'E-mail ou senha inválidos.' });
  }
  req.session.client = { id: account.id, email: account.email };
  req.session.save(err => err ? res.status(500).json({ error: 'Falha ao iniciar sessão.' }) : res.json({ client: publicClientView(account) }));
});
app.get('/api/public/auth/me', async (req, res) => {
  if (!req.session.client) return res.status(401).json({ error: 'Não autenticado.' });
  const { rows } = await pool.query(
    `SELECT id,name,email,cpf,phone,addresses,created_at FROM locafios.public_accounts
     WHERE tenant_id=$1 AND id=$2 AND active=true`, [TENANT_ID, req.session.client.id]
  );
  if (!rows[0]) return res.status(401).json({ error: 'Sessão expirada.' });
  res.json({ client: publicClientView(rows[0]) });
});
app.post('/api/public/auth/logout', (req, res) => {
  delete req.session.client;
  req.session.save(err => err ? res.status(500).json({ error: 'Falha ao encerrar sessão.' }) : res.status(204).end());
});

app.get('/api/state', requireAuth, async (_req, res) => {
  const { rows } = await pool.query('SELECT app,public_portal,revision,updated_at FROM locafios.app_state WHERE tenant_id=$1', [TENANT_ID]);
  if (!rows[0]) return res.json({ app: null, publicPortal: null, revision: 0 });
  const appData = structuredClone(rows[0].app);
  if (appData && Array.isArray(appData.clients)) {
    const { rows: secrets } = await pool.query('SELECT legacy_client_id,address_index,secrets_ciphertext,secrets_iv,secrets_auth_tag FROM locafios.legacy_address_secrets WHERE tenant_id=$1', [TENANT_ID]);
    for (const secret of secrets) {
      const client = appData.clients.find(c => Number(c.id) === Number(secret.legacy_client_id));
      if (client?.addresses?.[secret.address_index]) {
        try {
          const value = decrypt({ secret_ciphertext:secret.secrets_ciphertext,secret_iv:secret.secrets_iv,secret_auth_tag:secret.secrets_auth_tag }, 'secret').toString('utf8');
          client.addresses[secret.address_index].passwords = value;
        } catch { /* segredo corrompido: não interromper carregamento do sistema */ }
      }
    }
  }
  res.json({ app: appData, publicPortal: rows[0].public_portal, revision: rows[0].revision, updatedAt: rows[0].updated_at });
});
const commentThrottle = new Map();
app.post('/api/public/comments', async (req, res) => {
  const now = Date.now(), key = req.ip;
  const prior = commentThrottle.get(key) || [];
  const recent = prior.filter(t => now - t < 60_000);
  if (recent.length >= 3) return res.status(429).json({ error: 'Aguarde antes de enviar outro comentário.' });
  recent.push(now); commentThrottle.set(key, recent);
  const author = String(req.body?.author || 'Cliente').trim().slice(0,80);
  const message = String(req.body?.message || '').trim().slice(0,1500);
  const rating = Math.max(1, Math.min(5, Number(req.body?.rating || 5)));
  if (!message) return res.status(400).json({ error: 'Escreva um comentário.' });
  const comment = { id: crypto.randomUUID(), author, message, rating, createdAt: new Date().toISOString().slice(0,10), approved: false };
  await pool.query(
    `INSERT INTO locafios.app_state(tenant_id,app,public_portal,revision,updated_at)
     VALUES($1,NULL,jsonb_build_object('publicComments',jsonb_build_array($2::jsonb)),1,now())
     ON CONFLICT(tenant_id) DO UPDATE SET
       public_portal=jsonb_set(
         COALESCE(locafios.app_state.public_portal,'{}'::jsonb),
         '{publicComments}',
         (COALESCE(locafios.app_state.public_portal->'publicComments','[]'::jsonb) || jsonb_build_array($2::jsonb)),
         true),
       revision=locafios.app_state.revision+1,updated_at=now()`,
    [TENANT_ID, JSON.stringify(comment)]
  );
  res.status(201).json({ ok: true, comment });
});

app.get('/api/public/bootstrap', async (req, res) => {
  const { rows } = await pool.query('SELECT app,public_portal FROM locafios.app_state WHERE tenant_id=$1', [TENANT_ID]);
  const appData = rows[0]?.app || {};
  const portal = rows[0]?.public_portal || {};
  const clientId = req.session.client?.id;
  res.json({
    products: (appData.products || []).filter(p => !p.is_laundry_supply).map(p => ({
      id:p.id,name:p.name,price:p.price,size:p.size,color:p.color,category:p.category,photo:p.photo
    })),
    company: { name: appData.company_config?.name || 'LocaFios' },
    portal: {
      config: portal.config || {},
      offers: (portal.offers || []).filter(o => o.active !== false),
      publicComments: (portal.publicComments || []).filter(c => c.approved === true),
      clientBudgets: clientId ? (portal.clientBudgets || []).filter(x => String(x.clientAccountId) === String(clientId)) : [],
      orderRequests: clientId ? (portal.orderRequests || []).filter(x => String(x.clientAccountId) === String(clientId)) : [],
      segmentConfig: portal.segmentConfig || {}
    }
  });
});

app.put('/api/public/state', async (req, res) => {
  if (!req.session.client) return res.status(401).json({ error: 'Login de cliente necessário.' });
  const clientId = req.session.client.id;
  const incoming = req.body?.publicPortal || {};
  const { rows } = await pool.query('SELECT public_portal FROM locafios.app_state WHERE tenant_id=$1', [TENANT_ID]);
  const current = rows[0]?.public_portal || {};
  const mergeOwned = (key) => {
    const before = Array.isArray(current[key]) ? current[key] : [];
    const submitted = Array.isArray(incoming[key]) ? incoming[key] : [];
    const keep = before.filter(item => String(item.clientAccountId) !== String(clientId));
    const mine = submitted.filter(item => String(item.clientAccountId) === String(clientId)).slice(0, 100);
    return [...mine, ...keep];
  };
  const beforeComments = Array.isArray(current.publicComments) ? current.publicComments : [];
  const incomingComments = Array.isArray(incoming.publicComments) ? incoming.publicComments : [];
  const known = new Set(beforeComments.map(c => String(c.id)));
  const newComments = incomingComments.filter(c => !known.has(String(c.id))).slice(0, 5).map(c => ({
    id: crypto.randomUUID(), author: String(c.author || 'Cliente').slice(0,80),
    message: String(c.message || '').slice(0,1500), createdAt: new Date().toISOString().slice(0,10), approved: false
  })).filter(c => c.message.trim());
  const next = {
    ...current,
    clientBudgets: mergeOwned('clientBudgets'),
    orderRequests: mergeOwned('orderRequests'),
    publicComments: [...newComments, ...beforeComments].slice(0, 300)
  };
  await pool.query(
    `INSERT INTO locafios.app_state(tenant_id,app,public_portal,revision,updated_at)
     VALUES($1,NULL,$2,1,now())
     ON CONFLICT(tenant_id) DO UPDATE SET public_portal=EXCLUDED.public_portal,
       revision=locafios.app_state.revision+1,updated_at=now()`,
    [TENANT_ID,next]
  );
  res.json({ ok: true });
});


// Projeta os registros centrais do legado nas tabelas relacionais. Cada lote usa
// uma transação SQL; a coluna extra preserva campos específicos do domínio.
async function syncCoreRelational(appState) {
  const cx = await pool.connect();
  try {
    await cx.query('BEGIN');
    await cx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [TENANT_ID]);
    const clients = Array.isArray(appState.clients) ? appState.clients : [];
    const products = Array.isArray(appState.products) ? appState.products : [];
    const orders = Array.isArray(appState.orders) ? appState.orders : [];
    const clientIds = new Map();
    const productIds = new Map();
    for (const c of clients) {
      const legacy = Number(c.id); if (!Number.isSafeInteger(legacy)) continue;
      const r = await cx.query(`INSERT INTO locafios.clients
        (tenant_id,legacy_id,name,doc_number,phone,email,is_host,discount_pct,discount_val,credit_balance,notes,extra)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        ON CONFLICT(tenant_id,legacy_id) DO UPDATE SET name=EXCLUDED.name,doc_number=EXCLUDED.doc_number,
        phone=EXCLUDED.phone,email=EXCLUDED.email,is_host=EXCLUDED.is_host,discount_pct=EXCLUDED.discount_pct,
        discount_val=EXCLUDED.discount_val,credit_balance=EXCLUDED.credit_balance,notes=EXCLUDED.notes,
        extra=EXCLUDED.extra,updated_at=now() RETURNING id`,
        [TENANT_ID,legacy,c.name||'Cliente',c.doc_number||c.cpf||null,c.phone||null,c.email||null,!!c.is_host,
         Number(c.discount_pct)||0,Number(c.discount_val)||0,Number(c.credit_balance)||0,c.notes||null,JSON.stringify(c)]);
      clientIds.set(String(c.id),r.rows[0].id);
      await cx.query('DELETE FROM locafios.client_addresses WHERE tenant_id=$1 AND client_id=$2',[TENANT_ID,r.rows[0].id]);
      for (const [idx,a] of (c.addresses||[]).entries()) {
        await cx.query(`INSERT INTO locafios.client_addresses(tenant_id,client_id,cep,street,number,complement,neighborhood,city,notes)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,[TENANT_ID,r.rows[0].id,a.cep||null,a.street||null,a.number||null,a.complement||null,a.neighborhood||null,a.city||null,a.notes||null]);
      }
    }
    for (const p of products) {
      const legacy=Number(p.id); if(!Number.isSafeInteger(legacy)) continue;
      const r=await cx.query(`INSERT INTO locafios.products
        (tenant_id,legacy_id,name,category,size_label,color,photo_url,rental_price,replacement_price,qty_ready,qty_rented,qty_dirty,qty_laundry,qty_damaged,is_laundry_supply,laundry_unit,ncm,fiscal_unit,supplier_code,fiscal_description,gtin,cest,origin_code,purchase_cost,active,extra)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,true,$25)
        ON CONFLICT(tenant_id,legacy_id) DO UPDATE SET name=EXCLUDED.name,category=EXCLUDED.category,size_label=EXCLUDED.size_label,
        color=EXCLUDED.color,photo_url=EXCLUDED.photo_url,rental_price=EXCLUDED.rental_price,replacement_price=EXCLUDED.replacement_price,
        qty_ready=EXCLUDED.qty_ready,qty_rented=EXCLUDED.qty_rented,qty_dirty=EXCLUDED.qty_dirty,qty_laundry=EXCLUDED.qty_laundry,
        qty_damaged=EXCLUDED.qty_damaged,is_laundry_supply=EXCLUDED.is_laundry_supply,laundry_unit=EXCLUDED.laundry_unit,
        ncm=EXCLUDED.ncm,fiscal_unit=EXCLUDED.fiscal_unit,supplier_code=EXCLUDED.supplier_code,
        fiscal_description=EXCLUDED.fiscal_description,gtin=EXCLUDED.gtin,cest=EXCLUDED.cest,
        origin_code=EXCLUDED.origin_code,purchase_cost=EXCLUDED.purchase_cost,extra=EXCLUDED.extra,updated_at=now() RETURNING id`,
        [TENANT_ID,legacy,p.name||'Produto',p.category||null,p.size||p.size_label||null,p.color||null,p.photo||p.photo_url||null,
         Number(p.price)||0,Number(p.replacement_price)||0,Math.max(0,Number(p.qty_ready)||0),Math.max(0,Number(p.qty_rented)||0),
         Math.max(0,Number(p.qty_dirty)||0),Math.max(0,Number(p.qty_laundry)||0),Math.max(0,Number(p.qty_damaged)||0),
         !!p.is_laundry_supply,p.laundry_unit||'Un',String(p.ncm||'').replace(/\D/g,'').slice(0,8)||null,
         p.fiscal_unit||'UN',p.supplier_code||null,p.fiscal_description||null,p.gtin||null,
         String(p.cest||'').replace(/\D/g,'').slice(0,7)||null,p.origin_code||null,Number(p.purchase_cost)||0,JSON.stringify(p)]);
      productIds.set(String(p.id),r.rows[0].id);
    }
    for (const o of orders) {
      const legacy=Number(o.id); if(!Number.isSafeInteger(legacy)) continue;
      const clientId=clientIds.get(String(o.client_id))||null;
      const orderNumber=String(o.order_number||`LEG-${legacy}`);
      const r=await cx.query(`INSERT INTO locafios.orders
        (tenant_id,legacy_id,order_number,client_id,status,confirmed,delivery_date,delivery_time,return_date,return_time,
         delivery_method,return_method,total_amount,payment_status,delivery_address,logistics,extra)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
        ON CONFLICT(tenant_id,legacy_id) DO UPDATE SET order_number=EXCLUDED.order_number,client_id=EXCLUDED.client_id,
        status=EXCLUDED.status,confirmed=EXCLUDED.confirmed,delivery_date=EXCLUDED.delivery_date,delivery_time=EXCLUDED.delivery_time,
        return_date=EXCLUDED.return_date,return_time=EXCLUDED.return_time,delivery_method=EXCLUDED.delivery_method,
        return_method=EXCLUDED.return_method,total_amount=EXCLUDED.total_amount,payment_status=EXCLUDED.payment_status,
        delivery_address=EXCLUDED.delivery_address,logistics=EXCLUDED.logistics,extra=EXCLUDED.extra,updated_at=now() RETURNING id`,
        [TENANT_ID,legacy,orderNumber,clientId,o.status||'aberto',!!o.confirmed,o.delivery_date||null,o.delivery_time||null,
         o.return_date||null,o.return_time||null,o.delivery_method||null,o.return_method||null,Number(o.total_amount)||0,
         o.payment_status||null,JSON.stringify(o.address||{}),JSON.stringify(o.logistics||{}),JSON.stringify(o)]);
      await cx.query('DELETE FROM locafios.order_items WHERE tenant_id=$1 AND order_id=$2',[TENANT_ID,r.rows[0].id]);
      const periods=Array.isArray(o.periods)&&o.periods.length?o.periods:[{start_date:o.delivery_date,end_date:o.return_date,items:o.items||[]}];
      for(const period of periods) for(const it of (period.items||[])) {
        const pid=productIds.get(String(it.product_id))||null;
        await cx.query(`INSERT INTO locafios.order_items(tenant_id,order_id,product_id,product_name_snapshot,quantity,unit_price,replacement_price,period_data)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,[TENANT_ID,r.rows[0].id,pid,it.name||'Item',Math.max(1,Number(it.qty)||1),
          Number(it.price)||0,Number(it.replacement_price)||0,JSON.stringify({start_date:period.start_date||o.delivery_date||null,
          end_date:period.end_date||o.return_date||null,period_num:period.period_num||1})]);
      }
    }
    const overbooked = await cx.query(`WITH booked_days AS (
      SELECT p.legacy_id, d.day::date AS day, (p.qty_ready+p.qty_rented)::int AS stock,
             SUM(oi.quantity)::int AS reserved
      FROM locafios.products p
      JOIN locafios.order_items oi ON oi.tenant_id=p.tenant_id AND oi.product_id=p.id
      JOIN locafios.orders o ON o.id=oi.order_id AND o.tenant_id=p.tenant_id
      CROSS JOIN LATERAL generate_series(
        COALESCE((oi.period_data->>'start_date')::date,o.delivery_date),
        COALESCE((oi.period_data->>'end_date')::date,o.return_date), interval '1 day') d
      WHERE p.tenant_id=$1 AND o.confirmed=true
        AND lower(o.status) NOT IN ('cancelado','cancelada','cancelled')
        AND COALESCE(o.extra->>'pickup_completed','false') <> 'true'
      GROUP BY p.legacy_id,d.day,p.qty_ready,p.qty_rented
      HAVING SUM(oi.quantity) > (p.qty_ready+p.qty_rented)
    ) SELECT legacy_id,day,stock,reserved FROM booked_days ORDER BY day LIMIT 1`,[TENANT_ID]);
    if(overbooked.rows[0]) {
      const x=overbooked.rows[0];
      const err=new Error(`Estoque excedido para o produto ${x.legacy_id} em ${String(x.day).slice(0,10)}: ${x.reserved} reservado(s), ${x.stock} disponível(is).`);
      err.status=409; throw err;
    }
    await cx.query('COMMIT');
  } catch(e) { await cx.query('ROLLBACK'); throw e; }
  finally { cx.release(); }
}

app.put('/api/state', requireAuth, requireStateWrite, async (req, res) => {
  const rawApp = req.body?.app;
  const appState = sanitizeApp(rawApp);
  const publicPortal = sanitizePublicPortal(req.body?.publicPortal);
  if (!appState || typeof appState !== 'object' || Array.isArray(appState)) return res.status(400).json({ error: 'Estado inválido.' });
  await syncCoreRelational(appState);
  // Migra certificado legado do navegador para armazenamento cifrado no servidor, se presente.
  const legacyCert = rawApp?.company_config?.certificate;
  if (legacyCert?.base64 && legacyCert?.password) {
    const pfx = encrypt(Buffer.from(legacyCert.base64, 'base64'));
    const pwd = encrypt(Buffer.from(legacyCert.password, 'utf8'));
    await pool.query(
      `INSERT INTO locafios.integration_certificates
       (tenant_id,pfx_ciphertext,pfx_iv,pfx_auth_tag,password_ciphertext,password_iv,password_auth_tag,original_filename,updated_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())
       ON CONFLICT(tenant_id) DO UPDATE SET pfx_ciphertext=EXCLUDED.pfx_ciphertext,pfx_iv=EXCLUDED.pfx_iv,
        pfx_auth_tag=EXCLUDED.pfx_auth_tag,password_ciphertext=EXCLUDED.password_ciphertext,password_iv=EXCLUDED.password_iv,
        password_auth_tag=EXCLUDED.password_auth_tag,original_filename=EXCLUDED.original_filename,updated_at=now()`,
      [TENANT_ID,pfx.ciphertext,pfx.iv,pfx.tag,pwd.ciphertext,pwd.iv,pwd.tag,legacyCert.fileName || 'certificado-legado.pfx']
    );
  }
  // Guarda credenciais de acesso/wi-fi de endereços separadas e cifradas.
  for (const client of (Array.isArray(rawApp?.clients) ? rawApp.clients : [])) {
    const legacyId = Number(client.id);
    if (!Number.isSafeInteger(legacyId)) continue;
    await pool.query('DELETE FROM locafios.legacy_address_secrets WHERE tenant_id=$1 AND legacy_client_id=$2', [TENANT_ID,legacyId]);
    for (const [index, address] of (client.addresses || []).entries()) {
      if (typeof address.passwords === 'string' && address.passwords.length) {
        const secret = encrypt(Buffer.from(address.passwords, 'utf8'));
        await pool.query(
          `INSERT INTO locafios.legacy_address_secrets(tenant_id,legacy_client_id,address_index,secrets_ciphertext,secrets_iv,secrets_auth_tag,updated_at)
           VALUES($1,$2,$3,$4,$5,$6,now())
           ON CONFLICT(tenant_id,legacy_client_id,address_index) DO UPDATE SET
             secrets_ciphertext=EXCLUDED.secrets_ciphertext,secrets_iv=EXCLUDED.secrets_iv,
             secrets_auth_tag=EXCLUDED.secrets_auth_tag,updated_at=now()`,
          [TENANT_ID,legacyId,index,secret.ciphertext,secret.iv,secret.tag]
        );
      }
    }
  }
  // Migra contas públicas legadas com senha forte para bcrypt; senhas curtas exigem redefinição.
  for (const account of (Array.isArray(req.body?.publicPortal?.clientAccounts) ? req.body.publicPortal.clientAccounts : [])) {
    if (!account?.email || typeof account.password !== 'string' || account.password.length < 10) continue;
    const hash = await bcrypt.hash(account.password, 12);
    await pool.query(
      `INSERT INTO locafios.public_accounts(tenant_id,email,name,cpf,phone,addresses,password_hash)
       VALUES($1,lower($2),$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,email) DO NOTHING`,
      [TENANT_ID,account.email,account.name || account.email.split('@')[0],account.cpf || null,account.phone || null,
       JSON.stringify(account.addresses || []),hash]
    );
  }
  // Sincroniza credenciais de funcionários com hash bcrypt; nunca persiste a senha no snapshot.
  for (const emp of (Array.isArray(rawApp?.employees) ? rawApp.employees : [])) {
    if (!emp?.login || !emp?.name || !emp?.id) continue;
    const role = ['Administrador','Vendedor','Equipe'].includes(emp.role) ? emp.role : 'Equipe';
    if (typeof emp.password === 'string' && emp.password.length >= 10) {
      const hash = await bcrypt.hash(emp.password, 12);
      await pool.query(
        `INSERT INTO locafios.app_users(tenant_id,employee_legacy_id,full_name,username,password_hash,role,permissions,active)
         VALUES($1,$2,$3,lower($4),$5,$6,$7,true)
         ON CONFLICT(tenant_id,employee_legacy_id) DO UPDATE SET full_name=EXCLUDED.full_name,
           username=EXCLUDED.username,password_hash=EXCLUDED.password_hash,role=EXCLUDED.role,
           permissions=EXCLUDED.permissions,active=true,updated_at=now()`,
        [TENANT_ID, String(emp.id), emp.name, emp.login, hash, role, JSON.stringify(emp.permissions || {})]
      );
    } else {
      await pool.query(
        `UPDATE locafios.app_users SET full_name=$3,username=lower($4),role=$5,permissions=$6,updated_at=now()
         WHERE tenant_id=$1 AND employee_legacy_id=$2`,
        [TENANT_ID, String(emp.id), emp.name, emp.login, role, JSON.stringify(emp.permissions || {})]
      );
    }
  }
  const { rows } = await pool.query(
    `INSERT INTO locafios.app_state(tenant_id,app,public_portal,revision,updated_at)
     VALUES($1,$2,$3,1,now())
     ON CONFLICT(tenant_id) DO UPDATE SET app=EXCLUDED.app,public_portal=EXCLUDED.public_portal,
       revision=locafios.app_state.revision+1,updated_at=now()
     RETURNING revision`,
    [TENANT_ID, appState, publicPortal]
  );
  await audit(req, 'state.snapshot_saved', 'app_state', TENANT_ID, { revision: rows[0].revision });
  res.json({ ok: true, revision: rows[0].revision });
});


app.post('/api/inventory/availability', async (req,res,next) => {
  try {
    if (!req.session.user && !req.session.client) return res.status(401).json({error:'Faça login para consultar disponibilidade.'});
    const {startDate,endDate,items}=req.body||{};
    if(!/^\d{4}-\d{2}-\d{2}$/.test(startDate||'')||!/^\d{4}-\d{2}-\d{2}$/.test(endDate||'')||startDate>endDate||!Array.isArray(items)||!items.length)
      return res.status(400).json({error:'Informe período e itens válidos.'});
    const result=[];
    for(const item of items){
      const legacy=Number(item.product_id??item.productId), quantity=Math.max(1,Math.floor(Number(item.qty??item.quantity)||1));
      if(!Number.isSafeInteger(legacy)) return res.status(400).json({error:'Produto inválido.'});
      const {rows}=await pool.query(`WITH p AS (
        SELECT id,legacy_id,(qty_ready+qty_rented) AS pool FROM locafios.products WHERE tenant_id=$1 AND legacy_id=$2 AND active=true
      ), days AS (SELECT d::date AS day FROM generate_series($3::date,$4::date,interval '1 day') d),
      reserved AS (
        SELECT d.day,COALESCE(SUM(CASE WHEN o.id IS NOT NULL THEN oi.quantity ELSE 0 END),0)::int AS qty
        FROM days d CROSS JOIN p
        LEFT JOIN locafios.order_items oi ON oi.tenant_id=$1 AND oi.product_id=p.id
        LEFT JOIN locafios.orders o ON o.id=oi.order_id AND o.tenant_id=$1
          AND o.confirmed=true AND lower(o.status) NOT IN ('cancelado','cancelada','cancelled')
          AND COALESCE(o.extra->>'pickup_completed','false') <> 'true'
          AND COALESCE((oi.period_data->>'start_date')::date,o.delivery_date) <= d.day
          AND COALESCE((oi.period_data->>'end_date')::date,o.return_date) >= d.day
        GROUP BY d.day
      ) SELECT p.pool,d.day,GREATEST(0,p.pool-r.qty)::int AS available
        FROM p CROSS JOIN reserved r ORDER BY d.day`,[TENANT_ID,legacy,startDate,endDate]);
      if(!rows.length) return res.status(404).json({error:`Produto ${legacy} não encontrado no estoque relacional.`});
      const min= Math.min(...rows.map(x=>x.available));
      result.push({product_id:legacy,requested:quantity,available:min,ok:min>=quantity,
        daily:rows.map(x=>({date:String(x.day).slice(0,10),available:x.available}))});
    }
    res.json({ok:result.every(x=>x.ok),startDate,endDate,items:result});
  } catch(e){next(e);}
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });
const invoiceUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 15 * 1024 * 1024, files: 1 } });
const invoiceXmlParser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', removeNSPrefix: true, processEntities: false, parseTagValue: false, trimValues: true });
const asArray = value => value == null ? [] : Array.isArray(value) ? value : [value];
const textValue = value => value == null ? '' : String(value).trim();
function parseNfeXml(xml) {
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error('O XML contém DTD/ENTITY, conteúdo não permitido.');
  const valid = XMLValidator.validate(xml, { allowBooleanAttributes: false });
  if (valid !== true) throw new Error('XML inválido ou malformado.');
  const doc = invoiceXmlParser.parse(xml);
  const proc = doc.nfeProc || doc.NFe || doc;
  const nfe = proc.NFe || proc;
  const inf = nfe.infNFe || nfe;
  const ide = inf.ide || {}, emit = inf.emit || {}, total = inf.total?.ICMSTot || {};
  if (!inf.det) throw new Error('O XML não contém itens no grupo infNFe/det. Envie o XML autorizado da NF-e, não o DANFE em PDF.');
  const model = textValue(ide.mod);
  if (model && model !== '55') throw new Error('A importação estruturada aceita somente NF-e modelo 55.');
  const dets = asArray(inf.det);
  const items = dets.map((d,index) => {
    const p = d.prod || {}, icms = d.imposto?.ICMS || {}, icmsGroup = Object.values(icms)[0] || {};
    return {
      lineNumber: Number(d['@_nItem']) || index + 1,
      code: textValue(p.cProd), description: textValue(p.xProd), ncm: textValue(p.NCM).replace(/\D/g,'').slice(0,8),
      cfop: textValue(p.CFOP), unit: textValue(p.uCom)||'UN', quantity:Number(p.qCom)||0,
      unitPrice:Number(p.vUnCom)||0, totalPrice:Number(p.vProd)||0,
      ean:textValue(p.cEAN||p.cEANTrib), cest:textValue(p.CEST).replace(/\D/g,'').slice(0,7), originCode:textValue(icmsGroup.orig)
    };
  });
  const rawKey = textValue(inf['@_Id'] || proc.protNFe?.infProt?.chNFe || nfe.protNFe?.infProt?.chNFe);
  const accessKey = rawKey.replace(/^NFe/,'').replace(/\D/g,'');
  return {
    accessKey:accessKey.length===44?accessKey:null, issuerCnpj:textValue(emit.CNPJ||emit.CPF).replace(/\D/g,''),
    issuerName:textValue(emit.xNome||emit.xFant), issueDate:textValue(ide.dhEmi||ide.dEmi).slice(0,10)||null,
    invoiceNumber:textValue(ide.nNF)||null, totalAmount:Number(total.vNF)||0, items
  };
}
app.post('/api/purchase-invoices/upload', requireAuth, requireInventoryWrite, invoiceUpload.single('invoice'), async (req,res,next) => {
  try {
    if (!req.file) return res.status(400).json({error:'Selecione o arquivo da nota fiscal.'});
    const name = req.file.originalname || 'nota-fiscal';
    const ext = name.toLowerCase().split('.').pop();
    const allowed = ['xml','pdf','png','jpg','jpeg','webp'];
    if (!allowed.includes(ext)) return res.status(415).json({error:'Formato não aceito. Envie XML, PDF ou imagem.'});
    let parsed = null;
    if (ext === 'xml') {
      try { parsed = parseNfeXml(req.file.buffer.toString('utf8')); }
      catch (e) { return res.status(422).json({error:`Não foi possível interpretar a NF-e XML: ${e.message}`}); }
    }
    const hash = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
    const { rows } = await pool.query(`INSERT INTO locafios.purchase_invoices
      (tenant_id,file_name,mime_type,file_data,file_sha256,access_key,issuer_cnpj,issuer_name,issue_date,invoice_number,total_amount,notes,status,parsed_items,created_by)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
      ON CONFLICT(tenant_id,file_sha256) DO UPDATE SET file_name=EXCLUDED.file_name
      RETURNING id,file_name,access_key,issuer_cnpj,issuer_name,issue_date,invoice_number,total_amount,status,parsed_items`,
      [TENANT_ID,name,req.file.mimetype || 'application/octet-stream',req.file.buffer,hash,parsed?.accessKey,parsed?.issuerCnpj,
       parsed?.issuerName,parsed?.issueDate || null,parsed?.invoiceNumber,parsed?.totalAmount ?? null,
       String(req.body?.notes||'').slice(0,1000),parsed?'xml_lido':'anexada',JSON.stringify(parsed?.items||[]),req.session.user.id || null]);
    const row = rows[0];
    await audit(req,'purchase_invoice.uploaded','purchase_invoice',row.id,{fileName:name,xmlParsed:!!parsed});
    res.status(201).json({invoiceId:row.id,fileName:row.file_name,accessKey:row.access_key,issuerName:row.issuer_name,issueDate:row.issue_date,
      invoiceNumber:row.invoice_number,totalAmount:row.total_amount,status:row.status,items:row.parsed_items});
  } catch(e) { next(e); }
});
app.get('/api/purchase-invoices', requireAuth, requireInventoryWrite, async (_req,res,next) => {
  try {
    const { rows } = await pool.query(`SELECT id,file_name,access_key,issuer_name,issue_date,invoice_number,total_amount,status,created_at
      FROM locafios.purchase_invoices WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 100`,[TENANT_ID]);
    res.json({invoices:rows.map(x=>({id:x.id,fileName:x.file_name,accessKey:x.access_key,issuerName:x.issuer_name,issueDate:x.issue_date,
      invoiceNumber:x.invoice_number,totalAmount:x.total_amount,status:x.status,createdAt:x.created_at}))});
  } catch(e) { next(e); }
});
app.get('/api/purchase-invoices/:id/file', requireAuth, requireInventoryWrite, async (req,res,next) => {
  try {
    const {rows}=await pool.query('SELECT file_name,mime_type,file_data FROM locafios.purchase_invoices WHERE tenant_id=$1 AND id=$2',[TENANT_ID,req.params.id]);
    if(!rows[0]) return res.status(404).json({error:'Arquivo não encontrado.'});
    res.setHeader('Content-Type',rows[0].mime_type);
    res.setHeader('Content-Disposition',`inline; filename*=UTF-8''${encodeURIComponent(rows[0].file_name)}`);
    res.send(rows[0].file_data);
  } catch(e) { next(e); }
});
app.post('/api/purchase-invoices/:id/import', requireAuth, requireInventoryWrite, async (req,res,next) => {
  const cx=await pool.connect();
  try {
    const indices=[...new Set((Array.isArray(req.body?.indices)?req.body.indices:[]).map(Number).filter(Number.isInteger))];
    if(!indices.length || indices.length>500) return res.status(400).json({error:'Selecione entre 1 e 500 itens.'});
    await cx.query('BEGIN');
    const {rows}=await cx.query(`SELECT id,parsed_items,status,imported_item_indices,imported_product_count FROM locafios.purchase_invoices WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,[TENANT_ID,req.params.id]);
    if(!rows[0]) { await cx.query('ROLLBACK'); return res.status(404).json({error:'Nota fiscal não encontrada.'}); }
    const invoice=rows[0], parsed=invoice.parsed_items||[], already=new Set(invoice.imported_item_indices||[]);
    const stateResult=await cx.query('SELECT app,public_portal FROM locafios.app_state WHERE tenant_id=$1 FOR UPDATE',[TENANT_ID]);
    const appState=stateResult.rows[0]?.app||{};
    if(!Array.isArray(appState.products)) appState.products=[];
    let nextLegacy=Math.max(Date.now(),...appState.products.map(p=>Number(p.id)||0))+1;
    const imported=[];
    for(const index of indices){
      if(index<0 || index>=parsed.length) throw Object.assign(new Error('Item selecionado não existe no XML original.'),{status:422});
      if(already.has(index)) continue;
      const item=parsed[index], code=String(item.code||'').trim(), desc=String(item.description||'').trim();
      const ncm=String(item.ncm||'').replace(/\D/g,'');
      const qty=Number(item.quantity), unitPrice=Number(item.unitPrice)||0, ean=String(item.ean||'').trim();
      if(!desc) throw Object.assign(new Error('Item sem descrição não pode ser importado.'),{status:422});
      if(!Number.isSafeInteger(qty) || qty<=0) throw Object.assign(new Error(`A quantidade de "${desc}" deve ser um número inteiro maior que zero para entrada no estoque.`),{status:422});
      let dbMatch=null;
      if((ean && !/^SEM GTIN$/i.test(ean)) || code){
        const match=await cx.query(`SELECT id,legacy_id FROM locafios.products WHERE tenant_id=$1 AND
          (($2<>'' AND gtin=$2 AND $2<>'SEM GTIN') OR ($3<>'' AND supplier_code=$3)) ORDER BY CASE WHEN $2<>'' AND gtin=$2 THEN 0 ELSE 1 END LIMIT 1 FOR UPDATE`,[TENANT_ID,ean,code]);
        dbMatch=match.rows[0]||null;
      }
      let product=dbMatch?.legacy_id?appState.products.find(p=>String(p.id)===String(dbMatch.legacy_id)):null;
      if(!product && dbMatch?.legacy_id){
        const old=await cx.query('SELECT * FROM locafios.products WHERE id=$1',[dbMatch.id]);
        if(old.rows[0]){const x=old.rows[0];product={...(x.extra||{}),id:Number(dbMatch.legacy_id),name:x.name,price:Number(x.rental_price)||0,replacement_price:Number(x.replacement_price)||0,qty_ready:x.qty_ready,qty_rented:x.qty_rented,qty_dirty:x.qty_dirty,qty_laundry:x.qty_laundry,qty_damaged:x.qty_damaged,ncm:x.ncm,fiscal_unit:x.fiscal_unit,supplier_code:x.supplier_code,gtin:x.gtin,cest:x.cest,origin_code:x.origin_code,fiscal_description:x.fiscal_description,purchase_cost:Number(x.purchase_cost)||0};appState.products.push(product);}
      }
      if(!product){product={id:nextLegacy++,name:desc,price:0,replacement_price:0,qty_ready:0,qty_rented:0,qty_dirty:0,qty_laundry:0,qty_damaged:0,category:'Importado da NF-e',size:'',color:'',is_laundry_supply:false,laundry_unit:'Un',photo:'',stock_location:'Locação'};appState.products.push(product);}
      product.name=product.name||desc; product.ncm=ncm.length===8?ncm:(product.ncm||''); product.fiscal_unit=item.unit||product.fiscal_unit||'UN';
      product.supplier_code=code||product.supplier_code||''; product.gtin=ean&&!/^SEM GTIN$/i.test(ean)?ean:(product.gtin||'');
      product.cest=String(item.cest||'').replace(/\D/g,'').slice(0,7)||product.cest||''; product.origin_code=item.originCode||product.origin_code||'';
      product.fiscal_description=desc; product.purchase_cost=unitPrice; product.qty_ready=(Number(product.qty_ready)||0)+qty;
      const legacy=Number(product.id);
      const up=await cx.query(`INSERT INTO locafios.products
        (tenant_id,legacy_id,name,category,size_label,color,photo_url,rental_price,replacement_price,qty_ready,qty_rented,qty_dirty,qty_laundry,qty_damaged,is_laundry_supply,laundry_unit,ncm,fiscal_unit,supplier_code,fiscal_description,gtin,cest,origin_code,purchase_cost,extra)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
        ON CONFLICT(tenant_id,legacy_id) DO UPDATE SET name=EXCLUDED.name,qty_ready=EXCLUDED.qty_ready,ncm=EXCLUDED.ncm,fiscal_unit=EXCLUDED.fiscal_unit,
        supplier_code=EXCLUDED.supplier_code,fiscal_description=EXCLUDED.fiscal_description,gtin=EXCLUDED.gtin,cest=EXCLUDED.cest,origin_code=EXCLUDED.origin_code,
        purchase_cost=EXCLUDED.purchase_cost,extra=EXCLUDED.extra,updated_at=now() RETURNING id`,
        [TENANT_ID,legacy,product.name,product.category||null,product.size||null,product.color||null,product.photo||null,Number(product.price)||0,Number(product.replacement_price)||0,
         product.qty_ready,Number(product.qty_rented)||0,Number(product.qty_dirty)||0,Number(product.qty_laundry)||0,Number(product.qty_damaged)||0,!!product.is_laundry_supply,product.laundry_unit||'Un',
         product.ncm.length===8?product.ncm:null,product.fiscal_unit,product.supplier_code||null,product.fiscal_description||null,product.gtin||null,product.cest||null,product.origin_code||null,product.purchase_cost,JSON.stringify(product)]);
      await cx.query(`INSERT INTO locafios.purchase_invoice_items
        (tenant_id,invoice_id,supplier_code,gtin,description,ncm,cfop,commercial_unit,quantity,unit_price,total_price,line_number,imported,imported_product_legacy_id)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,true,$13) ON CONFLICT DO NOTHING`,
        [TENANT_ID,invoice.id,code||null,product.gtin||null,desc,ncm||null,item.cfop||null,item.unit||'UN',qty,unitPrice,Number(item.totalPrice)||qty*unitPrice,item.lineNumber||index+1,legacy]);
      already.add(index); imported.push({legacyId:legacy,name:product.name,ncm:product.ncm,unit:product.fiscal_unit,supplierCode:product.supplier_code,gtin:product.gtin,cest:product.cest,originCode:product.origin_code,unitCost:product.purchase_cost,stockAdded:qty,qtyReady:product.qty_ready,existing:Boolean(dbMatch)});
    }
    await cx.query(`INSERT INTO locafios.app_state(tenant_id,app,public_portal) VALUES($1,$2,$3)
      ON CONFLICT(tenant_id) DO UPDATE SET app=EXCLUDED.app,updated_at=now()`,[TENANT_ID,JSON.stringify(appState),JSON.stringify(stateResult.rows[0]?.public_portal||{})]);
    const complete=already.size>=parsed.length;
    await cx.query(`UPDATE locafios.purchase_invoices SET imported_item_indices=$3,imported_product_count=imported_product_count+$4,
      status=$5,imported_at=CASE WHEN $5='produtos_importados' THEN now() ELSE imported_at END WHERE tenant_id=$1 AND id=$2`,
      [TENANT_ID,invoice.id,[...already],imported.length,complete?'produtos_importados':'importacao_parcial']);
    await cx.query('COMMIT');
    await audit(req,'purchase_invoice.products_imported','purchase_invoice',invoice.id,{count:imported.length});
    res.json({ok:true,products:imported});
  } catch(e) { await cx.query('ROLLBACK').catch(()=>{}); next(e); }
  finally { cx.release(); }
});

app.get('/api/integrations/nfse/certificate/status', requireAuth, requireAdmin, async (_req, res) => {
  const { rows } = await pool.query(
    'SELECT original_filename,updated_at FROM locafios.integration_certificates WHERE tenant_id=$1', [TENANT_ID]
  );
  res.json({ configured: Boolean(rows[0]), filename: rows[0]?.original_filename || null, updatedAt: rows[0]?.updated_at || null });
});
app.post('/api/integrations/nfse/certificate', requireAuth, requireAdmin, upload.single('certificate'), async (req, res) => {
  if (!req.file || !/\.p12$|\.pfx$/i.test(req.file.originalname)) return res.status(400).json({ error: 'Envie um arquivo .pfx ou .p12.' });
  const password = req.body.password || '';
  if (!password) return res.status(400).json({ error: 'A senha do certificado é obrigatória.' });
  const pfx = encrypt(req.file.buffer), pwd = encrypt(Buffer.from(password, 'utf8'));
  await pool.query(
    `INSERT INTO locafios.integration_certificates
      (tenant_id,pfx_ciphertext,pfx_iv,pfx_auth_tag,password_ciphertext,password_iv,password_auth_tag,original_filename,updated_at)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())
     ON CONFLICT(tenant_id) DO UPDATE SET pfx_ciphertext=EXCLUDED.pfx_ciphertext,pfx_iv=EXCLUDED.pfx_iv,
      pfx_auth_tag=EXCLUDED.pfx_auth_tag,password_ciphertext=EXCLUDED.password_ciphertext,password_iv=EXCLUDED.password_iv,
      password_auth_tag=EXCLUDED.password_auth_tag,original_filename=EXCLUDED.original_filename,updated_at=now()`,
    [TENANT_ID,pfx.ciphertext,pfx.iv,pfx.tag,pwd.ciphertext,pwd.iv,pwd.tag,req.file.originalname]
  );
  await audit(req, 'nfse.certificate_updated', 'integration_certificate', TENANT_ID);
  res.json({ ok: true, filename: req.file.originalname });
});

// Ambiente é lido do estado persistido no servidor. O navegador não escolhe URL nem fornece credenciais.
const NFSE_BASES = {
  test: process.env.NFSE_TEST_BASE_URL || 'https://sefin.producaorestrita.nfse.gov.br/API/SefinNacional',
  prod: process.env.NFSE_PROD_BASE_URL || 'https://sefin.nfse.gov.br/SefinNacional'
};
app.post('/api/integrations/nfse/emit', requireAuth, requireAdmin, async (req, res) => {
  const { rows: states } = await pool.query('SELECT app FROM locafios.app_state WHERE tenant_id=$1', [TENANT_ID]);
  const state = states[0]?.app;
  const order = (state?.orders || []).find(o => String(o.id) === String(req.body?.orderId));
  if (!order) return res.status(404).json({ error: 'Pedido não encontrado.' });
  const env = state?.company_config?.nfse_environment === 'prod' ? 'prod' : 'test';
  if (env === 'prod' && process.env.NFSE_PRODUCTION_ENABLED !== 'true') {
    return res.status(409).json({ error: 'Produção bloqueada. Valide homologação e habilite NFSE_PRODUCTION_ENABLED no servidor.' });
  }
  const certResult = await pool.query('SELECT * FROM locafios.integration_certificates WHERE tenant_id=$1', [TENANT_ID]);
  if (!certResult.rows[0]) return res.status(409).json({ error: 'Certificado digital não cadastrado.' });

  // A API nacional recebe XML DPS no leiaute oficial (não o objeto JSON simplificado do HTML antigo).
  // Não simular número/chave de acesso. A emissão só é liberada após implementar e validar o builder
  // com os XSD vigentes, regras municipais e campos tributários da empresa.
  const dpsXml = req.body?.dpsXml;
  if (typeof dpsXml !== 'string' || !dpsXml.trim().startsWith('<?xml')) {
    return res.status(501).json({
      error: 'Integração mTLS e ambientes configurados, mas falta gerar/assinar XML DPS conforme XSD oficial vigente. Nenhuma nota foi emitida.',
      environment: env,
      apiBaseConfigured: NFSE_BASES[env]
    });
  }
  if (dpsXml.length > 2_000_000) return res.status(413).json({ error: 'XML DPS excede o limite.' });
  const cert = certResult.rows[0];
  const pfx = decrypt({
    pfx_ciphertext: cert.pfx_ciphertext, pfx_iv: cert.pfx_iv, pfx_auth_tag: cert.pfx_auth_tag
  }, 'pfx');
  const pass = decrypt({
    password_ciphertext: cert.password_ciphertext, password_iv: cert.password_iv, password_auth_tag: cert.password_auth_tag
  }, 'password').toString('utf8');
  const agent = new https.Agent({ pfx, passphrase: pass, minVersion: 'TLSv1.2' });
  try {
    const upstream = await new Promise((resolve, reject) => {
      const target = new URL(`${NFSE_BASES[env]}/nfse`);
      const request = https.request(target, {
        method: 'POST', agent,
        headers: { 'Content-Type': 'application/xml', 'Accept': 'application/xml', 'Content-Length': Buffer.byteLength(dpsXml) }
      }, response => {
        const chunks = [];
        response.on('data', chunk => chunks.push(chunk));
        response.on('end', () => resolve({ status: response.statusCode || 500, body: Buffer.concat(chunks).toString('utf8') }));
      });
      request.on('error', reject);
      request.setTimeout(45000, () => request.destroy(new Error('Timeout na SEFIN Nacional')));
      request.end(dpsXml);
    });
    if (upstream.status < 200 || upstream.status >= 300) {
      await audit(req, 'nfse.rejected', 'order', order.id, { environment: env, status: upstream.status });
      return res.status(502).json({ error: 'SEFIN Nacional rejeitou a DPS.', upstreamStatus: upstream.status, details: upstream.body.slice(0, 4000) });
    }
    await audit(req, 'nfse.upstream_response', 'order', order.id, { environment: env });
    return res.status(501).json({ error: 'Resposta recebida da SEFIN, mas o parser XML/retorno fiscal precisa ser validado antes de registrar a NFS-e.', xml: upstream.body.slice(0, 10000) });
  } catch (e) {
    return res.status(502).json({ error: 'Falha na comunicação mTLS com a SEFIN Nacional.', detail: e.message });
  } finally { agent.destroy(); }
});

app.use((err, req, res, next) => { console.error(err); if (res.headersSent) return next(err); res.status(err.status || 500).json({ error: err.status === 409 ? err.message : 'Erro interno ao processar a operação.' }); });

// O Netlify publica a pasta public como frontend estático. O Express serve arquivos
// apenas no modo local; na Function ele responde exclusivamente às rotas /api.
if (!process.env.NETLIFY) {
  app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));
  app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
}

async function bootstrap() {
  await pool.query('SET search_path TO locafios,public');
  await pool.query(
    `INSERT INTO locafios.tenants(id,legal_name,trade_name,cnpj)
     VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING`,
    [TENANT_ID, process.env.COMPANY_LEGAL_NAME || 'LocaFios', process.env.COMPANY_TRADE_NAME || 'LocaFios', process.env.COMPANY_CNPJ || null]
  );
  if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    const { rows } = await pool.query('SELECT id FROM locafios.app_users WHERE tenant_id=$1 AND username=lower($2)', [TENANT_ID, process.env.ADMIN_USERNAME]);
    if (!rows[0]) {
      await pool.query(
        `INSERT INTO locafios.app_users(tenant_id,employee_legacy_id,full_name,username,password_hash,role,permissions)
         VALUES($1,1,$2,lower($3),$4,'Administrador',$5)`,
        [TENANT_ID, process.env.ADMIN_NAME || 'Administrador', process.env.ADMIN_USERNAME, hash, JSON.stringify({})]
      );
    }
  }
}

// Inicialização idempotente por instância: cria tenant/admin se ainda não existirem.
let initialization;
export function initialize() {
  if (!initialization) initialization = bootstrap();
  return initialization;
}

export { app, pool };

// Permite continuar executando localmente com `npm start`.
if (process.argv[1] && path.resolve(process.argv[1]) === path.join(process.cwd(), 'server.js')) {
  initialize()
    .then(() => app.listen(PORT, () => console.log(`LocaFios API listening on ${PORT}`)))
    .catch(err => { console.error(err); process.exit(1); });
}
