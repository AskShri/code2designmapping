from django.urls import path, include
from api.urls import api_patterns, v2_patterns

urlpatterns = [
    path("api/v1/", include(api_patterns)),
    path("api/v2/", include((v2_patterns, "v2"), namespace="v2")),
]
