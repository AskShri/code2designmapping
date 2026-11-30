package main

import (
	"fmt"
	"net/http"
	"os"
)

var paymentsURL = os.Getenv("PAYMENTS_URL")

type Client struct{ baseURL string }

func NewClient() *Client { return &Client{baseURL: os.Getenv("INVENTORY_API_URL")} }

func (c *Client) Reserve() {
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+"/reserve", nil)
	http.DefaultClient.Do(req)
}

func handler(w http.ResponseWriter, r *http.Request) {
	http.Post(paymentsURL+"/charge", "application/json", nil)
	u := fmt.Sprintf("%s/refund", os.Getenv("REFUNDS_URL"))
	http.Get(u)
	NewClient().Reserve()
}

func main() {
	http.HandleFunc("/pay", handler)
	http.ListenAndServe(":8080", nil)
}
