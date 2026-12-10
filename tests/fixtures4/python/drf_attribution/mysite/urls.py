from django.urls import path, include
from rest_framework.routers import DefaultRouter
from shop import views

router = DefaultRouter()
router.register(r"orders", views.OrderViewSet)

urlpatterns = [
    path("api/", include(router.urls)),
    path("hook", views.webhook),
    path("openfn", views.open_fn),
    path("adminfn", views.admin_fn),
    path("nobody", views.NoPerms.as_view()),
    path("feed", views.Feed.as_view()),
]
