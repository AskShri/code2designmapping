from django.urls import path, re_path
from . import views
urlpatterns = [
    path("", views.index),
    path("<int:pk>/", views.detail),
    path("hook/", views.hook),
    re_path(r"^legacy/(?P<pk>\d+)/$", views.legacy),
]
