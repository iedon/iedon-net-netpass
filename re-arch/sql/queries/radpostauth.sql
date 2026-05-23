-- name: ListRadpostauth :many
SELECT * FROM radpostauth ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: CountRadpostauth :one
SELECT COUNT(*) FROM radpostauth;

-- name: ListRadpostauthByUser :many
SELECT * FROM radpostauth WHERE username = ? ORDER BY id DESC LIMIT ? OFFSET ?;
