package main

import (
	"database/sql"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	_ "github.com/lib/pq"

	"example.com/echofx/api"
)

var db *sql.DB

func requireAuth(next echo.HandlerFunc) echo.HandlerFunc { return next }

// handler named like an auth helper: must not become a control
func getUser(c echo.Context) error { return c.String(http.StatusOK, "u") }

func listOrders(c echo.Context) error {
	rows, _ := db.Query("SELECT id, total FROM orders")
	defer rows.Close()
	return c.NoContent(http.StatusOK)
}

func login(c echo.Context) error { return c.NoContent(http.StatusOK) }

func main() {
	db, _ = sql.Open("postgres", "")
	e := echo.New()
	e.GET("/orders", listOrders, requireAuth)
	e.POST("/login", login, middleware.RateLimiter(nil))
	e.GET("/me", getUser, middleware.Logger())
	e.GET("/plain", getUser)
	api.Register(e.Group("/api"))
	e.Logger.Fatal(e.Start(":8080"))
}
