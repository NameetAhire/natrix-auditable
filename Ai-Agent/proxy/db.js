const Database = require('better-sqlite3');
const { createClient } = require('@libsql/client');
const path = require('path');

// ── Local SQLite (synchronous — keeps all server.js call sites unchanged) ────
const dbPath = process.env.DB_PATH || path.join(__dirname, 'threat_intel.db');
const localDb = new Database(dbPath);

// ── Turso Cloud Client (async — persistent across Render restarts) ─────────
const TURSO_URL   = process.env.TURSO_DB_URL;
const TURSO_TOKEN = process.env.TURSO_DB_TOKEN;
const turso = (TURSO_URL && TURSO_TOKEN)
  ? createClient({ url: TURSO_URL, authToken: TURSO_TOKEN })
  : null;

if (turso) {
  console.log('[TURSO] Cloud persistence enabled →', TURSO_URL);
} else {
  console.log('[TURSO] No cloud URL set — using local SQLite only (data will reset on Render restart)');
}

let _isRestoring = false; // Prevents circular mirror writes during restore

const bcrypt = require('bcryptjs');

// ── Schema SQL ────────────────────────────────────────────────────────────────
const SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    api_key TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
  );
   CREATE TABLE IF NOT EXISTS domains (
     id TEXT PRIMARY KEY,
     tenant_id TEXT NOT NULL,
     domain_name TEXT UNIQUE NOT NULL,
     origin_url TEXT NOT NULL,
     status TEXT DEFAULT 'active',
     slug TEXT,
     status_token TEXT,
     activation_status TEXT DEFAULT 'pending',
     activated_at TEXT,
     customer_type TEXT DEFAULT 'gateway',
     attacks_blocked INTEGER DEFAULT 0,
     FOREIGN KEY(tenant_id) REFERENCES tenants(id)
   );
   CREATE TABLE IF NOT EXISTS learned_signatures (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     pattern TEXT UNIQUE NOT NULL,
     threatType TEXT NOT NULL,
     learnedAt TEXT NOT NULL,
     source TEXT NOT NULL,
     hitCount INTEGER DEFAULT 0,
     status TEXT DEFAULT 'candidate'
   );
  CREATE TABLE IF NOT EXISTS learned_user_agents (user_agent TEXT PRIMARY KEY);
  CREATE TABLE IF NOT EXISTS learned_subnets (subnet TEXT PRIMARY KEY);
  CREATE TABLE IF NOT EXISTS evolution_log (
    id TEXT PRIMARY KEY,
    time TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL,
    generation INTEGER NOT NULL,
    thresholdChanges TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS system_stats (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'client',
    assigned_domain TEXT NOT NULL DEFAULT 'all',
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS whitelist_patterns (
    id TEXT PRIMARY KEY,
    pattern TEXT UNIQUE NOT NULL,
    pattern_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS gate_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    client_ip TEXT,
    domain_name TEXT,
    probability REAL NOT NULL,
    is_attack INTEGER NOT NULL,
    applicable INTEGER NOT NULL,
    enforced INTEGER NOT NULL,
    mode TEXT,
    contract TEXT NOT NULL,
    threshold REAL,
    latency_ms REAL
  );
  CREATE INDEX IF NOT EXISTS idx_gate_decisions_time ON gate_decisions(time);
`;

// ── Initialize local SQLite schema ────────────────────────────────────────────
localDb.exec(SCHEMA_SQL);

// Safe migrations
try { localDb.exec("ALTER TABLE domains ADD COLUMN slug TEXT;"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN status_token TEXT;"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN activation_status TEXT DEFAULT 'pending';"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN activated_at TEXT;"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN customer_type TEXT DEFAULT 'gateway';"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN attacks_blocked INTEGER DEFAULT 0;"); } catch (e) {}
try { localDb.exec("ALTER TABLE learned_signatures ADD COLUMN status TEXT DEFAULT 'candidate';"); } catch (e) {}

// Rename legacy dashboard domain to new Vercel domain (idempotent)
try { localDb.exec("UPDATE domains SET domain_name='natrix-dashboard.vercel.app', origin_url='https://natrix-dashboard.vercel.app', slug='natrix-dashboard-vercel-app' WHERE domain_name='dashboard-delta-nine-97.vercel.app';"); } catch (e) {}
try { localDb.exec("ALTER TABLE domains ADD COLUMN attacks_blocked INTEGER DEFAULT 0;"); } catch (e) {}
try { localDb.exec("ALTER TABLE learned_signatures ADD COLUMN status TEXT DEFAULT 'active';"); } catch (e) {}

// Clean legacy seeds
try { localDb.prepare("DELETE FROM domains WHERE id = 'dom-portfolio' OR domain_name = 'portfolio.local'").run(); } catch (e) {}

// Seed default stats
const _initStats = localDb.prepare('INSERT OR IGNORE INTO system_stats (key, value) VALUES (?, ?)');
['generation', 'totalAttacksSeen', 'attacksBlockedByLearning', 'pcap_trained_count', 'pcap_trained_at']
  .forEach(k => _initStats.run(k, 0));

// Seed default admin with bcrypt
const defaultAdminHash = bcrypt.hashSync('1234', 10);
localDb.prepare('INSERT OR IGNORE INTO users (id, username, password, role, assigned_domain, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  .run('usr-admin-01', 'admin', defaultAdminHash, 'admin', 'all', new Date().toISOString());

// Seed nameet admin account (production credentials)
const nameetHash = bcrypt.hashSync('780017', 10);
localDb.prepare('INSERT OR IGNORE INTO users (id, username, password, role, assigned_domain, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  .run('usr-nameet-01', 'nameet', nameetHash, 'admin', 'all', new Date().toISOString());

// Migrate existing plaintext admin password to bcrypt hash if necessary
try {
  const existingAdmin = localDb.prepare("SELECT id, password FROM users WHERE username = 'admin'").get();
  if (existingAdmin && existingAdmin.password === '1234') {
    localDb.prepare("UPDATE users SET password = ? WHERE id = ?").run(defaultAdminHash, existingAdmin.id);
  }
} catch (e) {}

// Seed default demo tenant and client domains if missing
try {
  localDb.prepare('INSERT OR IGNORE INTO tenants (id, name, api_key, created_at) VALUES (?, ?, ?, ?)').run(
    'tenant-demo', 'Demo Tenant', 'key_demo_tenant', new Date().toISOString()
  );

  const insertDomainStmt = localDb.prepare(`
    INSERT OR IGNORE INTO domains 
    (id, tenant_id, domain_name, origin_url, status, slug, status_token, activation_status, activated_at, customer_type, attacks_blocked) 
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insertDomainStmt.run(
    'dom-portfolio-nameet',
    'tenant-demo',
    'nameetahire.vercel.app',
    'https://nameetahire.vercel.app',
    'active',
    'nameetahire-vercel-app',
    'st_46905d2b689ec6f7',
    'active',
    new Date().toISOString(),
    'gateway',
    0
  );

  insertDomainStmt.run(
    'dom-soc-dashboard',
    'tenant-demo',
    'natrix-dashboard.vercel.app',
    'https://natrix-dashboard.vercel.app',
    'active',
    'natrix-dashboard-vercel-app',
    'st_cdef06617d4c89b6',
    'active',
    new Date().toISOString(),
    'gateway',
    0
  );
} catch (e) {}

// ── Wrap prepare() to auto-mirror writes to Turso (fire-and-forget) ──────────
const _origPrepare = localDb.prepare.bind(localDb);

localDb.prepare = function (sql) {
  const stmt = _origPrepare(sql);
  const isWrite = /^\s*(INSERT|UPDATE|DELETE|REPLACE)/i.test(sql.trim());

  if (isWrite && turso) {
    const _origRun = stmt.run.bind(stmt);
    stmt.run = function (...args) {
      // Execute locally (synchronous — no changes needed in server.js)
      const result = _origRun(...args);

      // Mirror to Turso asynchronously (non-blocking, fire-and-forget)
      if (!_isRestoring) {
        const flatArgs = args.flat().map(v => (v === undefined ? null : v));
        turso.execute({ sql, args: flatArgs }).catch(e =>
          console.log(`[TURSO] Mirror failed: ${e.message} | SQL: ${sql.substring(0, 60)}`)
        );
      }

      return result;
    };
  }

  return stmt;
};

// ── Restore from Turso on startup (fills local SQLite from cloud data) ────────
const RESTORE_ORDER = [
  'system_stats', 'tenants', 'users', 'domains',
  'whitelist_patterns', 'learned_signatures',
  'learned_user_agents', 'learned_subnets', 'evolution_log',
  'gate_decisions'
];

localDb.restoreFromCloud = async function () {
  if (!turso) {
    console.log('[TURSO] Skipping cloud restore — no credentials configured.');
    return;
  }

  // 1. Initialize schema in Turso cloud (idempotent)
  console.log('[TURSO] Ensuring cloud schema exists...');
  try {
    // Split into individual statements (Turso doesn't support multi-statement)
    const statements = SCHEMA_SQL.split(';')
      .map(s => s.trim())
      .filter(s => s.length > 0);
    for (const stmt of statements) {
      await turso.execute(stmt + ';').catch(() => {}); // ignore "already exists"
    }

    // Safe column migrations for existing Turso tables (CREATE TABLE IF NOT EXISTS won't add columns)
    const migrations = [
      "ALTER TABLE domains ADD COLUMN slug TEXT;",
      "ALTER TABLE domains ADD COLUMN status_token TEXT;",
      "ALTER TABLE domains ADD COLUMN activation_status TEXT DEFAULT 'pending';",
      "ALTER TABLE domains ADD COLUMN activated_at TEXT;",
      "ALTER TABLE domains ADD COLUMN customer_type TEXT DEFAULT 'gateway';",
      "ALTER TABLE domains ADD COLUMN attacks_blocked INTEGER DEFAULT 0;",
      "ALTER TABLE learned_signatures ADD COLUMN status TEXT DEFAULT 'candidate';",
      "UPDATE domains SET domain_name='natrix-dashboard.vercel.app', origin_url='https://natrix-dashboard.vercel.app', slug='natrix-dashboard-vercel-app' WHERE domain_name='dashboard-delta-nine-97.vercel.app';",
    ];
    for (const m of migrations) {
      await turso.execute(m).catch(() => {}); // ignore "duplicate column"
    }
  } catch (e) {
    console.log('[TURSO] Schema init warning:', e.message);
  }

  // 2. Restore data from Turso into local SQLite (only if local tables are empty)
  console.log('[TURSO] Restoring data from cloud...');
  _isRestoring = true;
  let totalRestored = 0;

  for (const table of RESTORE_ORDER) {
    try {
      const localCount = _origPrepare(`SELECT COUNT(*) as cnt FROM ${table}`).get();

      if (localCount.cnt === 0) {
        // Local is empty — fetch from Turso and seed
        const cloudResult = await turso.execute(`SELECT * FROM ${table}`);
        if (cloudResult.rows.length > 0) {
          const cols = cloudResult.columns;
          const placeholders = cols.map(() => '?').join(', ');
          const insertSql = `INSERT OR IGNORE INTO ${table} (${cols.join(', ')}) VALUES (${placeholders})`;
          const insertStmt = _origPrepare(insertSql);

          for (const row of cloudResult.rows) {
            try {
              insertStmt.run(...cols.map(c => row[c] ?? null));
            } catch (_) { /* skip constraint errors */ }
          }

          totalRestored += cloudResult.rows.length;
          console.log(`[TURSO]  ✓ ${table}: restored ${cloudResult.rows.length} rows from cloud`);
        } else {
          console.log(`[TURSO]  · ${table}: empty in cloud (first deploy)`);
        }
      } else {
        console.log(`[TURSO]  ✓ ${table}: ${localCount.cnt} rows (local, cloud sync active)`);
      }
    } catch (e) {
      console.log(`[TURSO]  ✗ ${table}: ${e.message}`);
    }
  }

  _isRestoring = false;
  console.log(`[TURSO] Restore complete. ${totalRestored} records synced from cloud.\n`);
};

module.exports = localDb;
