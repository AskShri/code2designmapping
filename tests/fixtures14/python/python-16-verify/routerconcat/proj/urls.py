from django.urls import path, include
from rest_framework.routers import DefaultRouter
from api import views
from api.urls import api_patterns, v2_patterns

router = DefaultRouter()
router.register("things", views.ItemViewSet, basename="thing")

local_patterns = [path("a/", views.a)] + [path("b/", views.b)]

urlpatterns = [
    path("ping/", views.ping),
    path("local/", include(local_patterns)),
    path("api/v1/", include(api_patterns)),
    path("api/v2/", include((v2_patterns, "v2"), namespace="v2")),
    path("api/v3/", include([path("r/", include(router.urls))])),
    path("api/v4/", include((router.urls, "v4"))),
]
