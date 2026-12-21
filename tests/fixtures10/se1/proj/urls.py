from django.urls import path
from app.views import AView, BView
urlpatterns = [path('a', AView.as_view()), path('b', BView.as_view())]
