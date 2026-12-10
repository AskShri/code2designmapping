from django.urls import include, path

urlpatterns = [
    path("credit/", include("credit.urls")),
]
