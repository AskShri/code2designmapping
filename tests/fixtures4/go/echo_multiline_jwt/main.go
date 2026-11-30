package main

import (
	"net/http"

	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
)

func list(c echo.Context) error   { return c.JSON(http.StatusOK, nil) }
func create(c echo.Context) error { return c.JSON(http.StatusCreated, nil) }

func main() {
	e := echo.New()
	api := e.Group("/api")
	articles := api.Group("/articles", echojwt.WithConfig(
		echojwt.Config{
			Skipper: func(c echo.Context) bool {
				return c.Request().Method == "GET"
			},
			SigningKey: []byte("secret"),
		},
	))
	articles.POST("", create)
	articles.GET("", list)
	admin := api.Group("/admin",
		echojwt.JWT([]byte("secret")),
	)
	admin.GET("/stats", list)
	e.Logger.Fatal(e.Start(":8080"))
}
