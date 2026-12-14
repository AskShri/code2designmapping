from django.urls import path

from . import views

urlpatterns = [
    path("comment/", views.post_comment),
    path("login/", views.login_view),
    path("logout/", views.logout_view),
    path("me/", views.me),
]
