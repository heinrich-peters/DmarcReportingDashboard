-- Select the application database before running this idempotent migration.
CREATE TABLE IF NOT EXISTS sender_dns (
    source_ip VARCHAR(45) CHARACTER SET ascii PRIMARY KEY,
    hostnames JSON NOT NULL,
    status ENUM('resolved', 'not_found', 'timeout', 'error', 'pending') NOT NULL,
    checked_at TIMESTAMP NULL DEFAULT NULL
) ENGINE=InnoDB;

ALTER TABLE records ADD INDEX IF NOT EXISTS records_source_ip (source_ip);
