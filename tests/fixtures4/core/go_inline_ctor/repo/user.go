package repo

import "database/sql"

type UserRepo struct{ db *sql.DB }

func NewUserRepo(db *sql.DB) *UserRepo { return &UserRepo{db: db} }

func (r *UserRepo) All() { r.db.Query("SELECT name FROM users") }

func (r *UserRepo) Insert(name string) { r.db.Exec("INSERT INTO users (name) VALUES ($1)", name) }
