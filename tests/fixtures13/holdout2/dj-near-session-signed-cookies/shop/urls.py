from django.urls import path

from . import views

urlpatterns = [
    path("comment/", views.post_comment),
]
