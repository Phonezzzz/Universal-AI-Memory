CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
INSERT INTO meta VALUES('quarantine','0');
CREATE TABLE projects(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,
 created_at TEXT NOT NULL,created_by TEXT NOT NULL);
CREATE TABLE grants(principal TEXT NOT NULL,scope TEXT NOT NULL,permission TEXT NOT NULL
 CHECK(permission IN ('read','write','propose','verify')),PRIMARY KEY(principal,scope,permission));
CREATE TABLE tasks(
 id TEXT PRIMARY KEY,project TEXT NOT NULL REFERENCES projects(id),
 title TEXT NOT NULL,goal TEXT NOT NULL,criteria TEXT NOT NULL,limits TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','completed','deferred','blocked','pending')),
 last_result TEXT NOT NULL,next_step TEXT NOT NULL,blockers TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>=1),state_epoch INTEGER NOT NULL CHECK(state_epoch>=revision),
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,task TEXT NOT NULL REFERENCES tasks(id),
 state_epoch INTEGER NOT NULL,kind TEXT NOT NULL,principal TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX events_task_seq ON events(task,seq);
CREATE TABLE observations(task TEXT NOT NULL REFERENCES tasks(id),event_id TEXT NOT NULL,
 kind TEXT NOT NULL,summary TEXT NOT NULL,source TEXT NOT NULL,principal TEXT NOT NULL,
 state_epoch INTEGER NOT NULL,PRIMARY KEY(task,event_id));
CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,principal TEXT NOT NULL,action TEXT NOT NULL,
 scope TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE knowledge(
 id TEXT PRIMARY KEY,scope TEXT NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,text TEXT NOT NULL,
 source TEXT NOT NULL,confidence TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('proposed','accepted','rejected','superseded')),
 supersedes TEXT REFERENCES knowledge(id),created_by TEXT NOT NULL,created_at TEXT NOT NULL,
 reviewed_by TEXT,reviewed_at TEXT,review_reason TEXT);
CREATE INDEX knowledge_scope_status ON knowledge(scope,status);
CREATE UNIQUE INDEX accepted_replacement ON knowledge(supersedes) WHERE supersedes IS NOT NULL AND status IN ('accepted','superseded');
CREATE VIRTUAL TABLE knowledge_fts USING fts5(id UNINDEXED,title,text,tokenize='unicode61');
CREATE TABLE artifacts(sha256 TEXT PRIMARY KEY,data BLOB NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0));
CREATE TABLE task_artifacts(task TEXT NOT NULL REFERENCES tasks(id),sha256 TEXT NOT NULL REFERENCES artifacts(sha256),
 name TEXT NOT NULL, source TEXT NOT NULL,created_by TEXT NOT NULL,created_at TEXT NOT NULL,
 binding_epoch INTEGER NOT NULL, PRIMARY KEY(task,name,binding_epoch));
CREATE TABLE operations(op_id TEXT PRIMARY KEY,task TEXT NOT NULL REFERENCES tasks(id),
 kind TEXT NOT NULL,idempotency_key TEXT NOT NULL UNIQUE,description TEXT NOT NULL,payload_sha256 TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('unknown','confirmed')),receipt TEXT,proof TEXT,
 created_by TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 confirmed_by TEXT,CHECK((state='unknown' AND receipt IS NULL AND proof IS NULL AND confirmed_by IS NULL)
 OR (state='confirmed' AND receipt IS NOT NULL AND proof IS NOT NULL AND confirmed_by IS NOT NULL)));
CREATE INDEX operations_task ON operations(task);
PRAGMA user_version=1;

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
