from django.urls import path
from blog import views

urlpatterns = [
    path("model/<int:pk>/", views.by_model),
    path("manager/<int:pk>/", views.by_manager),
    path("custom/<int:pk>/", views.by_custom_manager),
    path("queryset/<int:pk>/", views.by_queryset),
    path("qsvar/<int:pk>/", views.by_qs_var),
    path("list/<int:pk>/", views.by_list),
]
