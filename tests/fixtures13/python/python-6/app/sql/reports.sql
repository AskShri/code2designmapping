-- name: monthly-signups
SELECT EXTRACT(MONTH FROM created_at) AS month, count(*) AS n
FROM accounts
GROUP BY month;
