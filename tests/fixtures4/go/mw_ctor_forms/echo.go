package main

import (
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func echoServer() {
	e := echo.New()
	u := e.Group("/u")
	u.Use(echojwt.WithConfig(echojwt.Config{}))
	u.GET("/b", eh)
	v := e.Group("/v")
	v.Use(middleware.JWTWithConfig(middleware.JWTConfig{SigningKey: []byte(secret)}))
	v.GET("/c", eh)
	e.Start(":1323")
}

func eh(c echo.Context) error { return nil }
