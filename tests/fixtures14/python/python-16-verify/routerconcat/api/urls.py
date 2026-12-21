from django.urls import path
from rest_framework.routers import DefaultRouter
from . import views

router = DefaultRouter()
router.register("items", views.ItemViewSet, basename="item")

v2_patterns = [path("d/", views.d)]
api_patterns = [path("c/", views.c)] + router.urls
