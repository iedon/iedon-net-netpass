-- name: ListRadusergroup :many
SELECT * FROM radusergroup ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountRadusergroup :one
SELECT COUNT(*) FROM radusergroup;

-- name: GetRadusergroup :one
SELECT * FROM radusergroup WHERE id = ? LIMIT 1;

-- name: CreateRadusergroup :execlastid
INSERT INTO radusergroup (username, groupname, priority) VALUES (?, ?, ?);

-- name: UpdateRadusergroup :exec
UPDATE radusergroup SET username = ?, groupname = ?, priority = ? WHERE id = ?;

-- name: DeleteRadusergroup :exec
DELETE FROM radusergroup WHERE id = ?;

-- name: DeleteRadusergroupByUsernames :exec
DELETE FROM radusergroup WHERE username IN (sqlc.slice(usernames));
