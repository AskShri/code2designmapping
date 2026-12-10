from django.urls import include, path

from . import views

extra_patterns = [
    path("reports/", views.report),
]

urlpatterns = [
    path("history/", views.history),
    path("<int:id>/", include([
        path("edit/", views.edit),
    ])),
    path("ns/", include(([path("report/", views.report)], "credit"))),
    path("extra/", include(extra_patterns)),
]
