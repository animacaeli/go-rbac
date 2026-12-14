-- 旧记录的 event_id 为 NULL，允许共存。重投使用同一事件 ID。
SET @ddl = IF(EXISTS(SELECT 1 FROM information_schema.columns
  WHERE table_schema=DATABASE() AND table_name='rbac_audit_logs' AND column_name='event_id'),
  'SELECT 1',
  'ALTER TABLE rbac_audit_logs ADD COLUMN event_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL, MODIFY COLUMN detail MEDIUMTEXT NULL');
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
SET @ddl = IF(EXISTS(SELECT 1 FROM information_schema.statistics
  WHERE table_schema=DATABASE() AND table_name='rbac_audit_logs' AND index_name='uk_event_id' AND non_unique=0),
  'SELECT 1',
  'ALTER TABLE rbac_audit_logs ADD UNIQUE KEY uk_event_id (event_id)');
PREPARE stmt FROM @ddl;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
