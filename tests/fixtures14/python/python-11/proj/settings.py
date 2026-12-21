INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django_celery_results", "feeds", "mail"]
ROOT_URLCONF = "proj.urls"
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql"}}
CELERY_BROKER_URL = "redis://redis:6379/0"
CELERY_RESULT_BACKEND = "django-db"
CELERY_TASK_ROUTES = {
    "feeds.tasks.*": {"queue": "feeds"},
}
