import Database from "better-sqlite3";

let localDbInstance: any = null;

export function initLocalDb(): any {
  if (localDbInstance) return localDbInstance;
  const db = new Database(":memory:");
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS local_users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS throttle_events (
      id TEXT PRIMARY KEY,
      actor_key TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      label TEXT
    );
    ALTER TABLE local_users ADD COLUMN display_name TEXT;
  `);
  localDbInstance = db;
  return db;
}

export function findLocalUser(id: string): any {
  const db = initLocalDb();
  return db.prepare("SELECT id, email, display_name FROM local_users WHERE id = ?").get(id);
}

export function insertLocalUser(id: string, email: string, passwordHash: string): void {
  const db = initLocalDb();
  db.prepare("INSERT INTO local_users (id, email, password_hash) VALUES (?, ?, ?)").run(
    id,
    email,
    passwordHash
  );
}

export function findBearerRecordByHash(tokenHash: string): any {
  const db = initLocalDb();
  return db.prepare("SELECT id, email FROM local_users WHERE password_hash = ?").get(tokenHash);
}
