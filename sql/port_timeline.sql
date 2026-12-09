-- Every check of one port target over time (needs --host: the host, or the target as host:port/probe)
-- requires: host
SELECT
    auditId,
    dateTime AS time_utc,
    target,
    result,
    connect_ms,
    check_ms,
    detail
FROM PortAudit
WHERE (host = :host OR target = :host)
  AND (:audit IS NULL OR auditId = :audit)
  AND (:since IS NULL OR dateTime >= :since)
  AND (:until IS NULL OR dateTime <  :until)
ORDER BY dateTime, id;
