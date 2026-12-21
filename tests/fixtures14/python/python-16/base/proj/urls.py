from django.urls import path, include
from api import views

local_patterns = [path("a/", views.a), path("b/", views.b)]

urlpatterns = [
    path("ping/", views.ping),
    path("local/", include(local_patterns)),
    path("named/", include((local_patterns, "loc"), namespace="loc")),
]
