package main

import (
	"github.com/gin-gonic/gin"
	ginprometheus "github.com/zsais/go-gin-prometheus"
)

func main() {
	r := gin.New()
	p := ginprometheus.NewPrometheus("gin")
	p.UseWithAuth(r, gin.Accounts{"admin": "secret"})
	r.GET("/hello", func(c *gin.Context) { c.String(200, "hi") })
	r.Run(":8080")
}
