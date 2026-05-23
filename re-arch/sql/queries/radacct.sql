-- name: GetRadacct :one
SELECT * FROM radacct WHERE radacctid = ? LIMIT 1;

-- name: ListRadacct :many
SELECT * FROM radacct ORDER BY acctstarttime DESC LIMIT ? OFFSET ?;

-- name: CountRadacct :one
SELECT COUNT(*) FROM radacct;

-- name: ListRadacctByUser :many
SELECT * FROM radacct
WHERE username = ?
ORDER BY acctstarttime DESC
LIMIT ? OFFSET ?;

-- name: CountRadacctByUser :one
SELECT COUNT(*) FROM radacct WHERE username = ?;

-- name: UpdateRadacct :exec
UPDATE radacct SET
  acctstoptime = ?,
  acctsessiontime = ?,
  acctinputoctets = ?,
  acctoutputoctets = ?,
  acctterminatecause = ?
WHERE radacctid = ?;

-- name: DeleteRadacct :exec
DELETE FROM radacct WHERE radacctid = ?;

-- name: ListAllRadiusUsernames :many
SELECT username FROM radcheck
UNION
SELECT username FROM radreply
UNION
SELECT username FROM radusergroup;
