package main

import "github.com/gin-gonic/gin"

func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) { c.Next() } }

func ping(c *gin.Context)      {}
func okItems(c *gin.Context)   {}
func commented(c *gin.Context) {}
func wrapped(c *gin.Context)   {}
func reports(c *gin.Context)   {}

func registerReports(rg *gin.RouterGroup) {
	rg.GET("/items", reports)
}

func main() {
	r := gin.Default()
	r.GET("/ping", ping)

	a := r.Group("/ok", AuthRequired())
	a.GET("/items", okItems)

	b := r.Group("/commented", AuthRequired()) // signed-in users only
	b.GET("/items", commented)

	c := r.Group("/wrapped",
		AuthRequired(),
	)
	c.GET("/items", wrapped)

	registerReports(r.Group("/reports", AuthRequired()))
	registerPublic(r)
	registerPrivate(r)
	registerAdmin(r)

	r.Run()
}
