from django.urls import path, re_path
from . import views
urlpatterns = [
    re_path(r"^orders/(?P<order_id>[0-9]+)/?$", views.order_detail),
    re_path(r"^items/(\d+)/$", views.item_detail),
    path("ping/", views.ping),
]
