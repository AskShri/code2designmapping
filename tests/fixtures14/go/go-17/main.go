package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func ok(w http.ResponseWriter, r *http.Request) {}

func main() {
	http.HandleFunc("/healthz", ok)
	http.Handle("/metrics", promhttp.Handler())
	http.HandleFunc("GET /livez", ok)
	http.ListenAndServe(":8080", nil)
}

func ginApp() {
	r := gin.Default()
	r.Any("/health", func(c *gin.Context) {})
	r.Match([]string{"GET", "HEAD"}, "/ping", func(c *gin.Context) {})
	r.Handle("GET", "/version", func(c *gin.Context) {})
	r.GET("/jobs/:id/status", func(c *gin.Context) {})
	r.POST("/jobs/status", func(c *gin.Context) {})
	r.GET("/orders/status", func(c *gin.Context) {})
	r.Run()
}

func fiberApp() {
	app := fiber.New()
	app.All("/ready", func(c *fiber.Ctx) error { return nil })
	app.Head("/live", func(c *fiber.Ctx) error { return nil })
	app.Listen(":1")
}

func echoApp() {
	e := echo.New()
	e.Any("/status", func(c echo.Context) error { return nil })
	e.Start(":2")
}

func muxApp() {
	r := mux.NewRouter()
	r.HandleFunc("/health", ok).Methods("GET", "HEAD")
	r.HandleFunc("/readyz", ok).Methods(http.MethodGet)
	r.HandleFunc("/pingz", ok)
	http.ListenAndServe(":3", r)
}

func chiApp() {
	r := chi.NewRouter()
	r.Get("/healthcheck", ok)
	r.HandleFunc("/version", ok)
	r.Method("GET", "/metrics", promhttp.Handler())
	r.Route("/{tenant}", func(r chi.Router) {
		r.Get("/health", ok)
	})
	http.ListenAndServe(":4", r)
}
