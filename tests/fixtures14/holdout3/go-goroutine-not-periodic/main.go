package main

import (
	"errors"
	"net"
	"net/http"
	"time"
)

func ping() error { return errors.New("x") }

// waitForDB retries a bounded number of times at start-up, then exits.
func waitForDB() {
	for i := 0; i < 5; i++ {
		if ping() == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

// serveConns is an accept loop that backs off on temporary errors.
func serveConns(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go handle(c)
	}
}

func handle(c net.Conn) { c.Close() }

// worker drains a channel with a per-item timeout.
func worker(ch chan int) {
	for {
		select {
		case v := <-ch:
			_ = v
		case <-time.After(time.Minute):
			return
		}
	}
}

func main() {
	go waitForDB()
	ln, _ := net.Listen("tcp", ":9000")
	go serveConns(ln)
	ch := make(chan int)
	go worker(ch)
	http.ListenAndServe(":8080", nil)
}
