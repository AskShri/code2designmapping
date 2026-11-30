from django.urls import path
from .views import Decorated, Inherited, OrderEdit, OrderList, Stats

urlpatterns = [
    path("edit/<int:pk>", OrderEdit.as_view()),
    path("inherited", Inherited.as_view()),
    path("decorated", Decorated.as_view()),
    path("stats", Stats.as_view()),
    path("orders", OrderList.as_view()),
]
