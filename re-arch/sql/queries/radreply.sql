-- name: ListRadreply :many
SELECT * FROM radreply ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountRadreply :one
SELECT COUNT(*) FROM radreply;

-- name: GetRadreply :one
SELECT * FROM radreply WHERE id = ? LIMIT 1;

-- name: CreateRadreply :execlastid
INSERT INTO radreply (username, attribute, op, value) VALUES (?, ?, ?, ?);

-- name: UpdateRadreply :exec
UPDATE radreply SET username = ?, attribute = ?, op = ?, value = ? WHERE id = ?;

-- name: DeleteRadreply :exec
DELETE FROM radreply WHERE id = ?;

-- name: DeleteRadreplyByUsernames :exec
DELETE FROM radreply WHERE username IN (sqlc.slice(usernames));
