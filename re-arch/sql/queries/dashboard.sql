-- name: CountTotalUsersWithPassword :one
SELECT COUNT(DISTINCT username) FROM radcheck WHERE attribute = ?;

-- name: CountTotalNas :one
SELECT COUNT(*) FROM nas;

-- name: CountCurrentlyOnline :one
SELECT COUNT(*) FROM radacct
WHERE acctstoptime IS NULL AND acctupdatetime >= ?;

-- name: CountAuthSince :one
SELECT
  COUNT(*)                                                       AS total,
  CAST(COALESCE(SUM(reply = 'Access-Accept'), 0) AS SIGNED)      AS accepted,
  CAST(COALESCE(SUM(reply = 'Access-Reject'), 0) AS SIGNED)      AS rejected
FROM radpostauth
WHERE authdate >= ?;

-- name: TopUsersByTrafficSince :many
SELECT
  username,
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED)               AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED)               AS output_octets,
  CAST(COALESCE(SUM(acctinputoctets + acctoutputoctets), 0) AS SIGNED) AS total_octets
FROM radacct
WHERE acctstarttime >= ?
GROUP BY username
ORDER BY total_octets DESC
LIMIT ?;

-- name: DailyTrafficSince :many
SELECT
  DATE(acctstarttime)                                AS bucket,
  CAST(COALESCE(SUM(acctinputoctets), 0)  AS SIGNED) AS input_octets,
  CAST(COALESCE(SUM(acctoutputoctets), 0) AS SIGNED) AS output_octets
FROM radacct
WHERE acctstarttime >= ?
GROUP BY DATE(acctstarttime)
ORDER BY bucket;

-- name: RecentConnections :many
SELECT * FROM radacct ORDER BY acctstarttime DESC LIMIT ?;

-- name: OnlineSessions :many
SELECT * FROM radacct
WHERE acctstoptime IS NULL AND acctupdatetime >= ?
ORDER BY acctstarttime DESC
LIMIT ? OFFSET ?;
