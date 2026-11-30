package main

import (
	"database/sql"

	"github.com/gin-gonic/gin"

	"example.com/golayers/handlers"
	"example.com/golayers/repo"
)

func main() {
	db, _ := sql.Open("postgres", "postgres://localhost/app")
	uh := &handlers.UserHandler{Repo: repo.NewUserRepo(db)}
	r := gin.Default()
	r.GET("/users", uh.List)
	r.POST("/users", uh.Create)
	r.Run(":8080")
}
