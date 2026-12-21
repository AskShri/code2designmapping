from django.urls import path
from . import views

urlpatterns = [
    path("posts/", views.list_posts),
    path("raw/", views.raw_posts),
    path("upd/", views.update_post),
    path("d/<int:pk>/", views.detail),
    path("comments/", views.raw_comments),
]
