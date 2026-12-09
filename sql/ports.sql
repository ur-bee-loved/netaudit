-- Port checks per target: share of checks up, how the others ended, TCP connect and whole-check times (needs ports.txt)
WITH base AS (
    SELECT * FROM PortAudit
    WHERE (:audit IS NULL OR auditId = :audit)
      AND (:host  IS NULL OR host = :host OR target = :host)
      AND (:since IS NULL OR dateTime >= :since)
      AND (:until IS NULL OR dateTime <  :until)
),
ranked AS (
    SELECT target, connect_ms,
           ROW_NUMBER() OVER (PARTITION BY target ORDER BY connect_ms) AS rn,
           COUNT(*)     OVER (PARTITION BY target)                     AS n
    FROM base
    WHERE result = 'up'
),
last AS (
    SELECT target, result, detail,
           ROW_NUMBER() OVER (PARTITION BY target ORDER BY dateTime DESC, id DESC) AS rn
    FROM base
)
SELECT
    b.target,
    COUNT(*)                                                         AS checks,
    ROUND(100.0 * SUM(b.result = 'up') / COUNT(*), 2)                AS up_pct,
    SUM(b.result = 'error')                                          AS errors,
    SUM(b.result = 'refused')                                        AS refused,
    SUM(b.result = 'timeout')                                        AS timeouts,
    SUM(b.result = 'unreachable')                                    AS unreachable,
    (SELECT ROUND(MIN(CASE WHEN r.rn * 100 >= r.n * 50 THEN r.connect_ms END), 2)
       FROM ranked r WHERE r.target = b.target)                      AS connect_p50_ms,
    (SELECT ROUND(MIN(CASE WHEN r.rn * 100 >= r.n * 95 THEN r.connect_ms END), 2)
       FROM ranked r WHERE r.target = b.target)                      AS connect_p95_ms,
    ROUND(AVG(CASE WHEN b.result = 'up' THEN b.check_ms END), 2)     AS check_mean_ms,
    (SELECT l.result || CASE WHEN l.detail <> '' THEN ': ' || l.detail ELSE '' END
       FROM last l WHERE l.target = b.target AND l.rn = 1)           AS last_result
FROM base b
GROUP BY b.target
ORDER BY up_pct, b.target;
