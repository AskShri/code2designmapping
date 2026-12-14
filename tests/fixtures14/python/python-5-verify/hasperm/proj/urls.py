from django.urls import path
from blog.admin import backoffice

urlpatterns = [
    path("backoffice/", backoffice.urls),
]
