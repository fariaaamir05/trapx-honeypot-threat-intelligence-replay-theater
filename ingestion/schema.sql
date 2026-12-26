-- Reference schema. The scripts create these tables themselves.
CREATE TABLE IF NOT EXISTS sessions(session_id TEXT PRIMARY KEY, src_ip TEXT,
  started_at TEXT, ended_at TEXT, event_count INTEGER);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, session_id TEXT,
  timestamp TEXT, event_type TEXT, raw_json TEXT);
CREATE TABLE IF NOT EXISTS offsets(path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);
CREATE TABLE IF NOT EXISTS session_indicators(session_id TEXT, type TEXT, indicator TEXT,
  PRIMARY KEY(session_id, type, indicator));
CREATE TABLE IF NOT EXISTS indicators(indicator TEXT, type TEXT, source TEXT, score INTEGER,
  tags TEXT, verdict TEXT, last_seen TEXT, PRIMARY KEY(indicator, type));
CREATE TABLE IF NOT EXISTS geo(indicator TEXT PRIMARY KEY, country TEXT, lat REAL,
  lon REAL, asn TEXT);
