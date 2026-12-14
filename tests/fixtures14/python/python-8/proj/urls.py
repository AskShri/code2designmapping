from django.urls import path
from shop import views

urlpatterns = [
    path("api/orders/", views.OrderApi.as_view()),
    path("account/", views.AccountPage.as_view()),
    path("cart/", views.cart),
]
