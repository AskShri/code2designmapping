from django.urls import path

from api.views import MeApi, PlainApi, ProfileApi

urlpatterns = [
    path("me/", MeApi.as_view()),
    path("profile/", ProfileApi.as_view()),
    path("plain/", PlainApi.as_view()),
]
