package main

import (
	"database/sql"

	"example.com/app/store"
	"example.com/app/web"
)

func main() {
	db, _ := sql.Open("sqlite3", "app.db")
	srv := web.NewServer()
	srv.ItemService = store.NewItemService(db)
	srv.Open()
}
