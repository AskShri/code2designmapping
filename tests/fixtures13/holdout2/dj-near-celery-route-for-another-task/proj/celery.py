from celery import Celery
app = Celery("proj", broker="redis://localhost:6379/0")
app.conf.task_default_queue = "default"
app.conf.task_routes = {"billing.tasks.mail": {"queue": "emails"}}
