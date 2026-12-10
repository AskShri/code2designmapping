package config

type (
	Config struct {
		AMQP amqpCfg
	}

	amqpCfg struct {
		URL      string `env:"AMQP_URL,required"`
		Exchange string `env:"ORDERS_EXCHANGE,required"`
	}
)
