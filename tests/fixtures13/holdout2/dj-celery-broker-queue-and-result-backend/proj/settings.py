SECRET_KEY = "x"
INSTALLED_APPS = ["django.contrib.contenttypes", "django_celery_results", "demoapp"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "proj"}}
CELERY_BROKER_URL = "amqp://guest:guest@localhost//"
CELERY_RESULT_BACKEND = "django-db"
