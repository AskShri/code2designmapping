from django.urls import path

from . import views

urlpatterns = [
    path("<int:question_id>/", views.detail),
    path("<int:question_id>/choices/", views.choices),
    path("<int:question_id>/wrapped/", views.detail_wrapped),
]
