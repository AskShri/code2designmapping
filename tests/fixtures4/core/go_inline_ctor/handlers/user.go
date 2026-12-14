package handlers

import (
	"github.com/gin-gonic/gin"

	"example.com/golayers/repo"
)

type UserHandler struct {
	repo *repo.UserRepo
}

func NewUserHandler(r *repo.UserRepo) *UserHandler { return &UserHandler{repo: r} }

func (h *UserHandler) List(c *gin.Context) { h.repo.All() }

func (h *UserHandler) Create(c *gin.Context) { h.repo.Insert(c.PostForm("name")) }
