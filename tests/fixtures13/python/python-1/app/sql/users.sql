-- name: get-by-id^
SELECT id, username, email FROM users WHERE id = :id;
