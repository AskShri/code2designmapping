from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.utils.decorators import method_decorator
from django.views import View
from rest_framework.generics import ListAPIView
from rest_framework.permissions import IsAdminUser
from rest_framework.views import APIView
from .models import Order


class OrderEdit(PermissionRequiredMixin, View):          # authz, not authn
    permission_required = "shop.change_order"

    def post(self, request, pk):
        Order.objects.filter(pk=pk).update(total=0)


class Protected(LoginRequiredMixin, View):
    pass


class Inherited(Protected):                              # mixin through a base class
    def get(self, request):
        return Order.objects.count()


@method_decorator(login_required, name="dispatch")
class Decorated(View):
    def get(self, request):
        return Order.objects.count()


class AdminBase(APIView):
    permission_classes = [IsAdminUser]


class Stats(AdminBase):                                  # permission_classes through a base class
    def get(self, request):
        return Order.objects.count()


class OrderList(ListAPIView):                            # ORM call in the class body
    queryset = Order.objects.all()
