ALTER TABLE knowledge ADD COLUMN priority INTEGER NOT NULL DEFAULT 0 CHECK(priority BETWEEN 0 AND 100);
CREATE TABLE task_dependencies(task TEXT NOT NULL REFERENCES tasks(id),knowledge_id TEXT NOT NULL REFERENCES knowledge(id),
 PRIMARY KEY(task,knowledge_id));
CREATE INDEX dependencies_knowledge ON task_dependencies(knowledge_id,task);
CREATE TABLE restore_plans(id TEXT PRIMARY KEY,digest TEXT NOT NULL UNIQUE,snapshot_sha256 TEXT NOT NULL,
 generation TEXT NOT NULL,inventory_sha256 TEXT NOT NULL,inventory TEXT NOT NULL,state_fingerprint TEXT NOT NULL,
 created_at TEXT NOT NULL,approved_at TEXT,activated_at TEXT);
CREATE TABLE restore_reservations(op_id TEXT PRIMARY KEY,idempotency_key TEXT NOT NULL UNIQUE,task_id TEXT NOT NULL,
 kind TEXT NOT NULL,description TEXT NOT NULL,payload_sha256 TEXT NOT NULL,receipt TEXT NOT NULL,source TEXT NOT NULL,
 plan_digest TEXT NOT NULL);
CREATE TABLE restore_task_reviews(task TEXT PRIMARY KEY REFERENCES tasks(id),plan_digest TEXT NOT NULL);
PRAGMA user_version=2;
