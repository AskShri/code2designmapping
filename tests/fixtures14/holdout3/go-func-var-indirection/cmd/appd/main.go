package main

import (
	"net/http"
	"net/url"

	"example.com/app/core"
	"example.com/app/web"
)

func postError(err error) {
	http.PostForm("https://errors.example.net/api/1/item", url.Values{"msg": {err.Error()}})
}

func main() {
	core.ReportError = postError
	http.ListenAndServe(":8080", web.Routes())
}
