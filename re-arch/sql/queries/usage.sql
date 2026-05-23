-- name: UserTrafficBetween :one
SELECT
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED) AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED) AS output_octets,
  COUNT(*)                                           AS sessions
FROM radacct
WHERE username = ? AND acctstarttime BETWEEN ? AND ?;

-- name: UserOnlineSessions :one
SELECT COUNT(*) FROM radacct
WHERE username = ? AND acctstoptime IS NULL AND acctupdatetime >= ?;

-- name: UserTimeseriesByDay :many
SELECT
  DATE(acctstarttime)                                AS bucket,
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED) AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED) AS output_octets,
  COUNT(*)                                           AS sessions
FROM radacct
WHERE username = ? AND acctstarttime BETWEEN ? AND ?
GROUP BY DATE(acctstarttime)
ORDER BY bucket;

-- name: UserTimeseriesByHour :many
SELECT
  DATE_FORMAT(acctstarttime, '%Y-%m-%d %H:00:00')    AS bucket,
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED) AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED) AS output_octets,
  COUNT(*)                                           AS sessions
FROM radacct
WHERE username = ? AND acctstarttime BETWEEN ? AND ?
GROUP BY DATE_FORMAT(acctstarttime, '%Y-%m-%d %H:00:00')
ORDER BY bucket;

-- name: UserTimeseriesByMonth :many
SELECT
  DATE_FORMAT(acctstarttime, '%Y-%m-01')             AS bucket,
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED) AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED) AS output_octets,
  COUNT(*)                                           AS sessions
FROM radacct
WHERE username = ? AND acctstarttime BETWEEN ? AND ?
GROUP BY DATE_FORMAT(acctstarttime, '%Y-%m-01')
ORDER BY bucket;
