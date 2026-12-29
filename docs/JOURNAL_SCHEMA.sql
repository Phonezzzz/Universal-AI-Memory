CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE binding(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
CREATE TABLE grants(principal TEXT NOT NULL,permission TEXT NOT NULL CHECK(permission IN('read','write')),PRIMARY KEY(principal,permission));
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,
 event_type TEXT NOT NULL,source TEXT NOT NULL,attribution TEXT NOT NULL,status TEXT NOT NULL,
 task_id TEXT,session_id TEXT,agent_id TEXT,operation_id TEXT,parent_event_id TEXT,
 privacy_class TEXT NOT NULL,summary TEXT NOT NULL,timestamp TEXT NOT NULL,state_epoch INTEGER NOT NULL,
 details TEXT NOT NULL,artifact_refs TEXT NOT NULL,prev_hash TEXT NOT NULL,event_hash TEXT NOT NULL);
CREATE INDEX events_type ON events(event_type,seq);
CREATE INDEX events_task ON events(task_id,seq);
CREATE INDEX events_agent ON events(agent_id,seq);
CREATE INDEX events_status ON events(status,seq);
CREATE INDEX events_operation ON events(operation_id,seq);
CREATE INDEX events_session ON events(session_id,seq);
CREATE INDEX events_time ON events(timestamp,seq);
CREATE VIRTUAL TABLE events_fts USING fts5(summary,event_type,metadata,tokenize='unicode61');
CREATE TABLE dedup(event_id TEXT PRIMARY KEY,payload_sha256 TEXT NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE files(path TEXT PRIMARY KEY,body TEXT NOT NULL,last_seq INTEGER NOT NULL);
CREATE TABLE scan_receipts(event_id TEXT PRIMARY KEY,payload_sha256 TEXT NOT NULL,state_epoch INTEGER NOT NULL,latest_seq INTEGER NOT NULL);
CREATE TABLE operation_identities(operation_id TEXT PRIMARY KEY,open_seq INTEGER NOT NULL);
CREATE TABLE managed_intents(operation_id TEXT PRIMARY KEY,event_id TEXT NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE operations(operation_id TEXT PRIMARY KEY,open_seq INTEGER NOT NULL,latest_seq INTEGER NOT NULL,
 state TEXT NOT NULL,source TEXT NOT NULL,attribution TEXT NOT NULL,agent_id TEXT,task_id TEXT,privacy_class TEXT NOT NULL,
 conflict INTEGER NOT NULL DEFAULT 0);
CREATE TABLE intake_identities(task_id TEXT PRIMARY KEY,last_seq INTEGER NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE intake(task_id TEXT PRIMARY KEY,body TEXT NOT NULL,last_seq INTEGER NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE task_state(task_id TEXT PRIMARY KEY,status TEXT NOT NULL,last_seq INTEGER NOT NULL,
 attribution TEXT NOT NULL,agent_id TEXT,privacy_class TEXT NOT NULL);
PRAGMA user_version=1;
