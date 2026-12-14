from django.urls import include, path
from rest_framework.routers import DefaultRouter
from .views import ItemViewSet

router = DefaultRouter()
router.register("items", ItemViewSet, basename="item")

urlpatterns = [
    path("internal/", include([
        path("__debug__/", include("debug_toolbar.urls")),
        path("api/", include(router.urls)),
    ])),
]
