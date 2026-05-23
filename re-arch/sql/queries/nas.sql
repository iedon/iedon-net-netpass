-- name: ListNas :many
SELECT * FROM nas ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountNas :one
SELECT COUNT(*) FROM nas;

-- name: GetNas :one
SELECT * FROM nas WHERE id = ? LIMIT 1;

-- name: GetNasByName :one
SELECT * FROM nas WHERE nasname = ? LIMIT 1;

-- name: CreateNas :execlastid
INSERT INTO nas (nasname, shortname, type, ports, secret, server, community, description)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateNas :exec
UPDATE nas SET nasname = ?, shortname = ?, type = ?, ports = ?, secret = ?, server = ?, community = ?, description = ?
WHERE id = ?;

-- name: DeleteNas :exec
DELETE FROM nas WHERE id = ?;
