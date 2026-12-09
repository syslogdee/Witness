-- Seed a handful of sample messages so the UI has something to show on first run.
-- Requires the schema (ingest_batches + partitioned messages).
INSERT INTO syslog.ingest_batches (batch_id, chain_seq, first_received, last_received, row_count, content_sha256, prev_chain, chain_sha256)
VALUES (1, 1, now() - interval '1 minute', now(), 6, '\x00', NULL, '\x00')
ON CONFLICT DO NOTHING;

INSERT INTO syslog.messages (received_at, batch_id, source_ip, hostname, facility, severity, app_name, event_id, message, raw)
VALUES
 (now() - interval '50s','1','10.0.0.11','web01',22,3,'sshd',NULL,'Failed password for root from 1.2.3.4 port 22 ssh2','\x00'),
 (now() - interval '40s','1','10.0.0.12','dc01',16,6,'WinEvt',4624,'An account was successfully logged on user=svc','\x00'),
 (now() - interval '30s','1','10.0.0.13','fw-edge',22,4,'snmp',NULL,'SNMP v2c trap 1.3.6.1.6.3.1.1.5.3 linkDown','\x00'),
 (now() - interval '20s','1','10.0.0.14','db02',2,2,'kernel',NULL,'Out of memory: Killed process 2381 (postgres)','\x00'),
 (now() - interval '10s','1','10.0.0.15','app01',17,5,'nginx',NULL,'upstream timed out while reading response header','\x00'),
 (now(),'1','10.0.0.16','app02',3,1,'cron',NULL,'ALERT: disk usage on /var exceeded 90%','\x00');
