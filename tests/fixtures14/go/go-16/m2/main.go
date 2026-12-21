package main

import (
	"github.com/Depado/ginprom"
	"github.com/gin-gonic/gin"
	ginprometheus "github.com/zsais/go-gin-prometheus"
)

func main() {
	r := gin.Default()
	p := ginprom.New(ginprom.Subsystem("gin"), ginprom.Path("/internal/metrics"))
	p.Use(r)
	r.Use(p.Instrument())
	r.GET("/hello", func(c *gin.Context) { c.String(200, "hi") })
	r.Run(":8080")
}

func other() {
	r2 := gin.New()
	gp := ginprometheus.NewPrometheus("gin")
	gp.Use(r2)
	r2.GET("/hello2", func(c *gin.Context) { c.String(200, "hi") })
	r2.Run(":8081")
}
