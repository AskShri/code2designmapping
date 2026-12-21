from django.urls import path
from mail import views

urlpatterns = [
    path("resync/", views.resync),
    path("remote/", views.remote),
]
