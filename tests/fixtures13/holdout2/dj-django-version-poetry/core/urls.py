from django.contrib import admin
from django.urls import include, path
urlpatterns = [path("staff/", include([path("admin/", admin.site.urls)]))]
