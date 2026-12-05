INSERT OR IGNORE INTO app_settings(key,value,updated_at) VALUES
 ('id_prefix_map','{"default":"B","audio":"B","video":"C","image":"D","document":"E","archive":"F","other":"G"}',datetime('now')),
 ('max_excerpt_chars','1000',datetime('now')),
 ('backup_interval_days','5',datetime('now')),
 ('folder_map_version','1',datetime('now')),
 ('replica_sync_interval_minutes','60',datetime('now'));
