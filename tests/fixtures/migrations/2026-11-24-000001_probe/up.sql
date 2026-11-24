SELECT pg_sleep(0.3);
CREATE TABLE migration_probe (step TEXT NOT NULL);
INSERT INTO migration_probe VALUES ('product');
