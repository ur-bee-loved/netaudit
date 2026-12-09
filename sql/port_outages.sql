-- Every stretch of consecutive port checks that were not up, per target, and how they ended (needs ports.txt)
WITH base AS (
    SELECT * FROM PortAudit
    WHERE (:audit IS NULL OR auditId = :audit)
      AND (:host  IS NULL OR host = :host OR target = :host)
      AND (:since IS NULL OR dateTime >= :since)
      AND (:until IS NULL OR dateTime <  :until)
),
flagged AS (
    SELECT *,
           ROW_NUMBER() OVER (PARTITION BY auditId, target ORDER BY dateTime, id)
         - ROW_NUMBER() OVER (PARTITION BY auditId, target, result = 'up' ORDER BY dateTime, id) AS island,
           ROW_NUMBER() OVER (PARTITION BY auditId, target ORDER BY dateTime DESC, id DESC) = 1 AS is_last
    FROM base
)
SELECT
    auditId,
    target,
    MIN(dateTime)                                 AS start_utc,
    MAX(dateTime)                                 AS end_utc,
    COUNT(*)                                      AS checks,
    GROUP_CONCAT(DISTINCT result)                 AS results,
    CASE WHEN MAX(is_last) THEN 'yes' ELSE '' END AS still_down_at_end
FROM flagged
WHERE result <> 'up'
GROUP BY auditId, target, island
ORDER BY start_utc, target;
