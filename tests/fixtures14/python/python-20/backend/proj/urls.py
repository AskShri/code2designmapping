from django.contrib import admin
from django.urls import path
from shop import views

urlpatterns = [path("cart/", views.cart), path("admin/", admin.site.urls)]
