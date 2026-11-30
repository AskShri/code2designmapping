from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from app import views

urlpatterns = [
    path("deco", views.deco),
    path("wrapped", csrf_exempt(views.wrapped)),
    path("wrapped-class", csrf_exempt(views.Wrapped.as_view())),
    path("method-deco", views.MethodDeco.as_view()),
    path("cookie", views.cookie),
    path("token", views.token),
    path("plain", views.plain),
]
