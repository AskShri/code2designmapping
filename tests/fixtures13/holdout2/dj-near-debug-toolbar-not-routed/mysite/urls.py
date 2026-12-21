from django.urls import include, path

# the toolbar is installed but its URLs are not included
urlpatterns = [
    path("pages/", include("pages.urls")),
]
