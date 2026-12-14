CREATE TABLE IF NOT EXISTS rbac_outbox (
    id          CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    channel     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    payload     MEDIUMTEXT NOT NULL,
    attempts    INT UNSIGNED NOT NULL,
    ready_at    DATETIME(3) NOT NULL,
    created_at  DATETIME(3) NOT NULL,
    PRIMARY KEY (id),
    KEY idx_outbox_due (channel, ready_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
