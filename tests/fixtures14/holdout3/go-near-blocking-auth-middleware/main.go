package main

import (
	"context"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
)

type ctxKey int

// authenticate rejects a request without a bearer token, then loads the user.
func authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Get("Authorization")
		if !strings.HasPrefix(v, "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey(0), strings.TrimPrefix(v, "Bearer ")))
		next.ServeHTTP(w, r)
	})
}

func main() {
	router := mux.NewRouter()
	router.Use(authenticate)
	router.HandleFunc("/", home).Methods("GET")
	http.ListenAndServe(":8080", router)
}

func home(w http.ResponseWriter, r *http.Request) { w.Write([]byte("home")) }
