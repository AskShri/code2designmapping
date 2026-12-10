-- :name find_user :one
select * from users where user_id = :user_id

-- :name delete_user :affected
delete from users where user_id = :user_id
