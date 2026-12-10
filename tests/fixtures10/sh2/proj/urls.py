from django.urls import path
from app import views
urlpatterns = [path('c', views.create), path('d', views.delete), path('u', views.update), path('r', views.read)]
