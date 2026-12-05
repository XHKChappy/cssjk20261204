CREATE TABLE IF NOT EXISTS id_registry (
  object_id TEXT PRIMARY KEY CHECK(length(object_id)=32),
  object_type TEXT NOT NULL CHECK(object_type IN ('file','article','reserved')),
  created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
SELECT file_id,'file',created_at FROM files;
INSERT OR IGNORE INTO id_registry(object_id,object_type,created_at)
SELECT article_id,'article',created_at FROM articles;
