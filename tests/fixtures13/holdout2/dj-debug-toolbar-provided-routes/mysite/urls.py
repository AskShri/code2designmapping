from django.urls import include, path

urlpatterns = [
    path("pages/", include("pages.urls")),
    path("__debug__/", include("debug_toolbar.urls")),
]
