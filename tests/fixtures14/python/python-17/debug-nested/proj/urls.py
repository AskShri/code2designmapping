from django.conf import settings
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from .views import ItemViewSet

router = DefaultRouter()
router.register("items", ItemViewSet, basename="item")

urlpatterns = [
    path("api/", include([
        path("v1/", include(router.urls)),
    ])),
]

if settings.DEBUG:
    urlpatterns += [
        path("dev/", include([
            path("__debug__/", include("debug_toolbar.urls")),
        ])),
    ]
