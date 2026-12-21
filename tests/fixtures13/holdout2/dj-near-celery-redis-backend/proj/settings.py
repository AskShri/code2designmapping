SECRET_KEY = "x"
INSTALLED_APPS = ["django.contrib.contenttypes", "demoapp"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "proj"}}
CELERY_BROKER_URL = "redis://localhost:6379/0"
CELERY_RESULT_BACKEND = "redis://localhost:6379/1"
CELERY_TASK_DEFAULT_QUEUE = "jobs"
