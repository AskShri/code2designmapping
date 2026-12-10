SECRET_KEY = "x"
ROOT_URLCONF = "proj.urls"
AUTH_USER_MODEL = "accounts.User"
INSTALLED_APPS = ["django.contrib.admin","django.contrib.auth","django.contrib.contenttypes","django.contrib.sessions","accounts","blog.apps.BlogConfig"]
MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware","django.contrib.auth.middleware.AuthenticationMiddleware"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql"}}
