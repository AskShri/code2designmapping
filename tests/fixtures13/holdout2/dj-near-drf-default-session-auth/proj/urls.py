from django.urls import path
from api.views import Me
urlpatterns = [path("me/", Me.as_view())]
