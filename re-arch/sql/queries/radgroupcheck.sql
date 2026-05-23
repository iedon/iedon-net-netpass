-- name: ListRadgroupcheck :many
SELECT * FROM radgroupcheck ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountRadgroupcheck :one
SELECT COUNT(*) FROM radgroupcheck;

-- name: GetRadgroupcheck :one
SELECT * FROM radgroupcheck WHERE id = ? LIMIT 1;

-- name: CreateRadgroupcheck :execlastid
INSERT INTO radgroupcheck (groupname, attribute, op, value) VALUES (?, ?, ?, ?);

-- name: UpdateRadgroupcheck :exec
UPDATE radgroupcheck SET groupname = ?, attribute = ?, op = ?, value = ? WHERE id = ?;

-- name: DeleteRadgroupcheck :exec
DELETE FROM radgroupcheck WHERE id = ?;
