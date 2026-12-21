package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

var db *gorm.DB

type Audit struct {
	gorm.Model
	ID  uint
	Msg string
}

type User struct {
	gorm.Model
	ID    uint
	Email string
}

type Invoice struct {
	gorm.Model
	ID    uint
	Total int
}

type aRequest struct{}
type bRequest struct{}
type cRequest struct{}
type userRequest struct{}

// Three unrelated receivers whose names sort before userRequest; two touch stores.
func (r *aRequest) save(db *gorm.DB) {
	var a Audit
	db.Create(&a)
}
func (r *bRequest) save(db *gorm.DB) {
	var inv Invoice
	db.Create(&inv)
}
func (r *cRequest) save(db *gorm.DB) {}

// The one actually called by the handler.
func (r *userRequest) save(db *gorm.DB) {
	var u User
	db.Create(&u)
}

func signUp(c *gin.Context) {
	req := &userRequest{}
	req.save(db)
	c.Status(http.StatusCreated)
}

func main() {
	db, _ = gorm.Open(postgres.Open("host=db"), &gorm.Config{})
	r := gin.Default()
	r.POST("/users", signUp)
	r.Run(":8080")
}
