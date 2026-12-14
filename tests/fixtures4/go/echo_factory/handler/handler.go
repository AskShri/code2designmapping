package handler

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

type Handler struct{}

func NewHandler() *Handler { return &Handler{} }

func (h *Handler) Register(g *echo.Group) {
	g.GET("/user", h.CurrentUser)
}

func (h *Handler) CurrentUser(c echo.Context) error { return c.String(http.StatusOK, "u") }

func Health(c echo.Context) error { return c.String(http.StatusOK, "ok") }
