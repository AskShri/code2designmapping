package api

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func requireAuth(next echo.HandlerFunc) echo.HandlerFunc { return next }

func listItems(c echo.Context) error { return c.NoContent(http.StatusOK) }

func Register(g *echo.Group) {
	g.GET("/items", listItems, requireAuth)
}
