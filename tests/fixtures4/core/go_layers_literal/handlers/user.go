package handlers

import (
	"github.com/gin-gonic/gin"

	"example.com/golayers/repo"
)

type UserHandler struct {
	Repo *repo.UserRepo
}

func NewUserHandler(r *repo.UserRepo) *UserHandler { return &UserHandler{Repo: r} }

func (h *UserHandler) List(c *gin.Context) { h.Repo.All() }

func (h *UserHandler) Create(c *gin.Context) { h.Repo.Insert(c.PostForm("name")) }
