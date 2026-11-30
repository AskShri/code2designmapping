import boto3
from django.http import HttpResponse
from rest_framework import viewsets
from rest_framework.views import APIView
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticatedOrReadOnly
from rest_framework.response import Response
from shop.models import Order, Event


def webhook(request):                       # plain Django view: DRF defaults do not apply
    Event.objects.create(body=request.body.decode())
    return HttpResponse("ok")


@api_view(["GET"])
@permission_classes([AllowAny])
def open_fn(request):                       # DRF view that opts out of the default
    return Response(Event.objects.count())


@api_view(["POST"])
@permission_classes([IsAdminUser])
def admin_fn(request):                      # authorization, replaces the default
    return Response(Order.objects.count())


class NoPerms(APIView):
    permission_classes = []                 # no permission check at all

    def get(self, request):
        return Response(Order.objects.count())


class Feed(APIView):
    permission_classes = [IsAuthenticatedOrReadOnly]   # anonymous GET allowed

    def get(self, request):
        return Response(Event.objects.count())


class OrderViewSet(viewsets.ModelViewSet):
    queryset = Order.objects.all()

    @action(detail=True, methods=["post"])
    def ship(self, request, pk=None):
        boto3.client("s3").put_object(Bucket="labels", Key=str(pk), Body=b"x")
        return Response({})
