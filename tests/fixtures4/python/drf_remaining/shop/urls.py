from django.urls import include, path, re_path
from rest_framework.routers import DefaultRouter
from .views import OrderDetail, ProductViewSet

router = DefaultRouter()
router.register(r"products", ProductViewSet)

urlpatterns = [
    re_path(r"^orders/(?P<order_id>[0-9]+)/?$", OrderDetail.as_view()),
    path("", include(router.urls)),
]
