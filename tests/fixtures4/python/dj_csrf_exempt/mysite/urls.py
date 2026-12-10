from django.urls import path
from hooks import views

urlpatterns = [
    path("hook", views.webhook),
    path("form", views.form),
]
