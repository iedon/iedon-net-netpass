-- name: ListNasreload :many
SELECT * FROM nasreload ORDER BY reloadtime DESC;

-- name: GetNasreload :one
SELECT * FROM nasreload WHERE nasipaddress = ? LIMIT 1;
