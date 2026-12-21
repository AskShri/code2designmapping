from django.contrib import admin
from django.urls import path
from blog.admin import editor_site
urlpatterns = [path("admin/", admin.site.urls), path("editor/", editor_site.urls)]
