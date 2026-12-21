from django.urls import include, path
urlpatterns = [path("backoffice/", include("core.urls"))]
