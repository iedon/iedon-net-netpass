-- name: ListRadgroupreply :many
SELECT * FROM radgroupreply ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountRadgroupreply :one
SELECT COUNT(*) FROM radgroupreply;

-- name: GetRadgroupreply :one
SELECT * FROM radgroupreply WHERE id = ? LIMIT 1;

-- name: CreateRadgroupreply :execlastid
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES (?, ?, ?, ?);

-- name: UpdateRadgroupreply :exec
UPDATE radgroupreply SET groupname = ?, attribute = ?, op = ?, value = ? WHERE id = ?;

-- name: DeleteRadgroupreply :exec
DELETE FROM radgroupreply WHERE id = ?;
