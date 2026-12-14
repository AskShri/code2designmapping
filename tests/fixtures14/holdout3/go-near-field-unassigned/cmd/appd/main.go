package main

import (
	"example.com/app/web"
)

func main() {
	srv := web.NewServer()
	srv.Open()
}
