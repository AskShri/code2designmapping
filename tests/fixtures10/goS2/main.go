package main

import (
	"net/http"

	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
)

func list(c echo.Context) error { return c.JSON(http.StatusOK, nil) }

func main() {
	e := echo.New()
	api := e.Group("/api")
	articles := api.Group("/articles", echojwt.WithConfig(
		echojwt.Config{
			Skipper: func(c echo.Context) bool {
				return c.Request().Method == "OPTIONS" || (c.Request().Method == "GET" && c.Path() != "/api/articles/feed")
			},
			SigningKey: []byte("secret"),
		},
	))
	articles.GET("", list)
	articles.GET("/feed", list)
	articles.OPTIONS("/feed", list)
	e.Logger.Fatal(e.Start(":8080"))
}
