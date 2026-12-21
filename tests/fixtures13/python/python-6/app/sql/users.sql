-- name: get-user-by-id^
SELECT id, username, email FROM users WHERE id = :id;

-- name: delete-user!
DELETE FROM users WHERE id = :id;
