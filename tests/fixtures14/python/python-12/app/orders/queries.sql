-- name: get-by-id^
SELECT * FROM orders WHERE id = :id;

-- name: monthly-totals
SELECT date_trunc('month', created_at) AS m, sum(total) FROM orders GROUP BY 1;
