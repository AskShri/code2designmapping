package main

import "github.com/gin-gonic/gin"

const adminPrefix = "/admin"

// two functions that both name their group g: each g is its own router
func registerPublic(r *gin.Engine) {
	g := r.Group("/pub")
	g.GET("/info", ping)
}

func registerPrivate(r *gin.Engine) {
	g := r.Group("/priv", AuthRequired())
	g.GET("/data", ping)
}

func registerAdmin(r *gin.Engine) {
	adm := r.Group(adminPrefix, AuthRequired())
	adm.GET("/stats", ping)
}
