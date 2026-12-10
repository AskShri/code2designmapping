from django.urls import path, re_path
from django.conf.urls import url
from . import views
urlpatterns = [
    re_path(r"^legacy/(?P<pk>\d+)/$", views.a),
    url(r"^articles/(?P<year>[0-9]{4})/$", views.b),
    re_path(r"^users/(\d+)/$", views.c),
    re_path(r"^files/(?P<path>.*)$", views.d),
    re_path(r"^api/v1/?$", views.e),
    re_path(r"^(?P<slug>[\w-]+)/comments/(?P<id>\d+)/$", views.f),
    re_path(r"^robots\.txt$", views.g),
    re_path(r"^(?:en|fr)/about/$", views.h),
    path("plain/<int:pk>/", views.i),
]
