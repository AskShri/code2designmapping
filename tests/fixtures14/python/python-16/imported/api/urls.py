from django.urls import path
from . import views

app_name = "api"
api_patterns = [path("c/", views.c)]
v2_patterns = [path("d/", views.d)]
