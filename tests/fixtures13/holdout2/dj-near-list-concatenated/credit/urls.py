from django.urls import path

from . import views

extra_patterns = [
    path("reports/", views.report),
]

urlpatterns = [
    path("history/", views.history),
] + extra_patterns
