SECRET_KEY = "x"
ROOT_URLCONF = "mysite.urls"
INSTALLED_APPS = ["django.contrib.contenttypes", "blog.apps.BlogConfig", "blog.tagging.apps.TaggingConfig"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "mysite"}}
