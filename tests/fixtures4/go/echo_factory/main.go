package main

import (
	"github.com/labstack/echo/v4"

	"example.com/echoapp/handler"
	"example.com/echoapp/router"
)

func main() {
	r := router.New()
	r.GET("/health", handler.Health)
	h := handler.NewHandler()
	h.Register(r.Group("/api"))
	r.Logger.Fatal(r.Start(":8080"))
	_ = echo.New
}
