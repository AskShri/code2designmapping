-- name: get-by-id^
SELECT id, total, customer_id FROM orders WHERE id = :id;
