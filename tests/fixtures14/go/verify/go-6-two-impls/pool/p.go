package pool

type Pool struct{ name string }

func NewPool() *Pool { return &Pool{} }

func (p *Pool) Start(name string) error { p.name = name; return nil }
