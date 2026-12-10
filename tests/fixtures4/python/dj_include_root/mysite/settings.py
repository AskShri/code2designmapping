from configurations import Configuration


class Base(Configuration):
    ROOT_URLCONF = "mysite.urls"
    INSTALLED_APPS = ["blog"]
