package core

import (
	"net/http"
	"net/url"
	"testing"
)

func TestReport(t *testing.T) {
	ReportError = func(err error) {
		http.PostForm("https://errors.example.net/api/1/item", url.Values{"msg": {err.Error()}})
	}
	ReportError(nil)
}
