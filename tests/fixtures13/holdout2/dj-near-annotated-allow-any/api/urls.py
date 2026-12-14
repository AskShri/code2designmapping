from django.urls import path

from api.views import PublicApi

urlpatterns = [path("public/", PublicApi.as_view())]
