from django.urls import path, include
from api import views

local_patterns = [path("a/", views.a)]
local_patterns += [path("b/", views.b)]

urlpatterns = [
    path("local/", include(local_patterns)),
]
