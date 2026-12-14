package web

import (
	"errors"
	"net/http"

	"example.com/app/core"
)

func Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fail", func(w http.ResponseWriter, r *http.Request) {
		core.ReportError(errors.New("boom"))
		w.WriteHeader(500)
	})
	return mux
}
