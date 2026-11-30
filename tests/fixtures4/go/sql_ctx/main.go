package main

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
)

var pool *pgxpool.Pool
var dbx *sqlx.DB

func main() {
	pool, _ = pgxpool.New(context.Background(), "")
	dbx = sqlx.MustConnect("postgres", "")
	http.HandleFunc("/articles", listArticles)
	http.HandleFunc("/orders", createOrder)
	http.HandleFunc("/touch", touchUser)
	http.HandleFunc("/invoices", listInvoices)
	http.HandleFunc("/payments", listPayments)
	http.HandleFunc("/logout", logout)
	http.HandleFunc("/audit", writeAudit)
	http.ListenAndServe(":8080", nil)
}

// pgx with an inline request context
func listArticles(w http.ResponseWriter, r *http.Request) {
	rows, _ := pool.Query(r.Context(), "SELECT id, title FROM articles")
	defer rows.Close()
}

func createOrder(w http.ResponseWriter, r *http.Request) {
	pool.Exec(r.Context(), "INSERT INTO orders (id) VALUES ($1)", 1)
}

// sqlx forms
func touchUser(w http.ResponseWriter, r *http.Request) {
	dbx.MustExec("UPDATE users SET last_seen = now() WHERE id = $1", 1)
}

func listInvoices(w http.ResponseWriter, r *http.Request) {
	rows, _ := dbx.Queryx("SELECT id FROM invoices")
	_ = rows
}

func listPayments(w http.ResponseWriter, r *http.Request) {
	var ids []int
	dbx.SelectContext(r.Context(), &ids, "SELECT id FROM payments")
}

// statement held in a variable, passed with an inline request context
func logout(w http.ResponseWriter, r *http.Request) {
	q := "DELETE FROM sessions WHERE id = $1"
	pool.Exec(r.Context(), q, 1)
}

// context expression containing a comma
func writeAudit(w http.ResponseWriter, r *http.Request) {
	tctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	_ = tctx
	pool.Exec(context.WithValue(r.Context(), "k", "v"), "INSERT INTO audit (msg) VALUES ($1)", "x")
}
