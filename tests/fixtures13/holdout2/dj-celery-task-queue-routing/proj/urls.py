from django.urls import path
from shop import views
urlpatterns = [path("go/", views.go), path("other/", views.other), path("rush/", views.rush), path("monthly/", views.monthly)]
