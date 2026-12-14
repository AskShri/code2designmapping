package main

import (
	"net/http"

	"example.com/app/web"
)

func main() {
	http.ListenAndServe(":8080", web.Routes())
}
