from django.urls import path
from . import views
urlpatterns = [
    path("staff/", views.staff),
    path("su/", views.su),
    path("li/", views.li),
    path("drfadmin/", views.drf_admin),
    path("drfauth/", views.drf_auth),
]
