from django.urls import path, include
from rest_framework.routers import DefaultRouter
from api import views

router = DefaultRouter()
router.register("things", views.ItemViewSet, basename="thing")

urlpatterns = [
    path("api/v4/", include((router.urls, "v4"))),
    path("api/v5/", include(router.urls)),
]
