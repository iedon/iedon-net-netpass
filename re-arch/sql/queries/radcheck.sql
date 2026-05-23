-- name: GetUserPassword :one
SELECT * FROM radcheck
WHERE username = ? AND attribute = sqlc.arg(attribute)
LIMIT 1;

-- name: DeleteUserPassword :exec
DELETE FROM radcheck
WHERE username = ? AND attribute = sqlc.arg(attribute);

-- name: InsertUserPassword :exec
INSERT INTO radcheck (username, attribute, op, value)
VALUES (?, ?, ?, ?);

-- name: ClearUserRadcheck :exec
DELETE FROM radcheck WHERE username = ?;

-- name: ListRadcheck :many
SELECT * FROM radcheck
ORDER BY id DESC
LIMIT ? OFFSET ?;

-- name: CountRadcheck :one
SELECT COUNT(*) FROM radcheck;

-- name: GetRadcheck :one
SELECT * FROM radcheck WHERE id = ? LIMIT 1;

-- name: CreateRadcheck :execlastid
INSERT INTO radcheck (username, attribute, op, value)
VALUES (?, ?, ?, ?);

-- name: UpdateRadcheck :exec
UPDATE radcheck SET username = ?, attribute = ?, op = ?, value = ?
WHERE id = ?;

-- name: DeleteRadcheck :exec
DELETE FROM radcheck WHERE id = ?;

-- name: DeleteRadcheckByUsernames :exec
DELETE FROM radcheck WHERE username IN (sqlc.slice(usernames));
