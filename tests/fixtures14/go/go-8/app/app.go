package app

import "example.com/app/worker"

type App struct{ Sub worker.Subscriber }

func (a *App) Run() error { return a.Sub.Listen("orders.created") }
