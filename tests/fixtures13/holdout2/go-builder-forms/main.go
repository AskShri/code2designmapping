package main

import (
	"database/sql"
	"net/http"

	sq "github.com/Masterminds/squirrel"
	"github.com/doug-martin/goqu/v9"
	_ "github.com/doug-martin/goqu/v9/dialect/postgres"
	"github.com/go-chi/chi/v5"

	"example.com/sq1/repo"
	_ "github.com/lib/pq"
)

var db *sql.DB
var gdb *goqu.Database

func listUsers(w http.ResponseWriter, r *http.Request) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	rows, _ := psql.Select("id", "name").From("users u").
		LeftJoin("profiles p ON p.user_id = u.id").
		RunWith(db).Query()
	_ = rows
}

func deleteOrder(w http.ResponseWriter, r *http.Request) {
	_, _ = sq.Delete("orders").Where(sq.Eq{"id": 1}).RunWith(db).Exec()
}

func goquSelect(w http.ResponseWriter, r *http.Request) {
	ds := goqu.From("items").Where(goqu.C("id").Eq(10))
	sqlStr, args, _ := ds.ToSQL()
	_, _ = db.Query(sqlStr, args...)
}

func goquUpdate(w http.ResponseWriter, r *http.Request) {
	q, args, _ := goqu.Update("accounts").Set(goqu.Record{"x": 1}).ToSQL()
	_, _ = db.Exec(q, args...)
}

func goquDb(w http.ResponseWriter, r *http.Request) {
	var out []struct{ ID int }
	_ = gdb.From("invoices").ScanStructs(&out)
}

func multiStmt(w http.ResponseWriter, r *http.Request) {
	q := sq.Select("*")
	q = q.From("audit_log")
	s, a, _ := q.ToSql()
	_, _ = db.Query(s, a...)
}

var tasks *repo.TaskRepo

func archived(w http.ResponseWriter, r *http.Request) {
	_ = tasks.Archived()
}

func main() {
	db, _ = sql.Open("postgres", "")
	gdb = goqu.New("postgres", db)
	r := chi.NewRouter()
	r.Get("/users", listUsers)
	r.Delete("/orders/{id}", deleteOrder)
	r.Get("/items", goquSelect)
	r.Put("/accounts", goquUpdate)
	r.Get("/invoices", goquDb)
	r.Get("/audit", multiStmt)
	r.Get("/archived", archived)
	http.ListenAndServe(":8080", r)
}
