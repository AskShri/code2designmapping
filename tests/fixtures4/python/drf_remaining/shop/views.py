from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticatedOrReadOnly
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Order, Product

class OrderDetail(APIView):
    permission_classes = (IsAuthenticatedOrReadOnly,)

    def get(self, request, order_id):
        return Response({"total": str(Order.objects.get(pk=order_id).total)})

    def delete(self, request, order_id):
        Order.objects.filter(pk=order_id).delete()
        return Response(status=204)

class ProductViewSet(viewsets.ModelViewSet):
    queryset = Product.objects.all()
