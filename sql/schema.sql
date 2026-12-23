CREATE DATABASE IF NOT EXISTS dmarc
    CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
USE dmarc;

CREATE TABLE reports (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_hash CHAR(64) CHARACTER SET ascii NOT NULL UNIQUE,
    fingerprint CHAR(64) CHARACTER SET ascii NOT NULL,
    organization VARCHAR(255) NOT NULL,
    reporter_email VARCHAR(320) NOT NULL,
    report_identifier VARCHAR(255) NOT NULL,
    domain VARCHAR(253) CHARACTER SET ascii NOT NULL,
    begin_epoch BIGINT UNSIGNED NOT NULL,
    end_epoch BIGINT UNSIGNED NOT NULL,
    published_policy VARCHAR(16) CHARACTER SET ascii NOT NULL,
    xml_document MEDIUMTEXT NOT NULL,
    imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX report_period (begin_epoch, end_epoch),
    INDEX domain_period (domain, begin_epoch)
) ENGINE=InnoDB;

CREATE TABLE records (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    report_id BIGINT UNSIGNED NOT NULL,
    source_ip VARCHAR(45) CHARACTER SET ascii NOT NULL,
    message_count INT UNSIGNED NOT NULL,
    disposition VARCHAR(16) CHARACTER SET ascii NOT NULL,
    dkim VARCHAR(4) CHARACTER SET ascii NOT NULL,
    spf VARCHAR(4) CHARACTER SET ascii NOT NULL,
    header_from VARCHAR(253) CHARACTER SET ascii NOT NULL,
    FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
    INDEX report_records (report_id, id),
    INDEX records_source_ip (source_ip)
) ENGINE=InnoDB;

CREATE TABLE sender_dns (
    source_ip VARCHAR(45) CHARACTER SET ascii PRIMARY KEY,
    hostnames JSON NOT NULL,
    status ENUM('resolved', 'not_found', 'timeout', 'error', 'pending') NOT NULL,
    checked_at TIMESTAMP NULL DEFAULT NULL
) ENGINE=InnoDB;

CREATE TABLE mailboxes (
    mailbox_key CHAR(64) CHARACTER SET ascii PRIMARY KEY,
    last_uid BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE messages (
    mailbox_key CHAR(64) CHARACTER SET ascii NOT NULL,
    uid BIGINT UNSIGNED NOT NULL,
    status ENUM('imported', 'ignored', 'failed') NOT NULL,
    error_code VARCHAR(64) CHARACTER SET ascii NULL,
    archive_pending BOOLEAN NOT NULL DEFAULT FALSE,
    processed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (mailbox_key, uid),
    FOREIGN KEY (mailbox_key) REFERENCES mailboxes(mailbox_key)
) ENGINE=InnoDB;
