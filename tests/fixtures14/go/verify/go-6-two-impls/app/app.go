package app

// Starter is what main starts.
type Starter interface {
	Start(name string) error
}

type App struct {
	Workers Starter
	Bus     Starter
}

func (a *App) Run() {
	a.Workers.Start("pool-1")
	a.Bus.Start("orders.created")
}
