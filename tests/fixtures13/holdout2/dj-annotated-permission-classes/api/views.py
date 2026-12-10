from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.mixins import ApiAuthMixin


class MeApi(ApiAuthMixin, APIView):
    def get(self, request):
        return Response({"id": request.user.id})


class ProfileApi(APIView):
    permission_classes: list = [IsAuthenticated]

    def get(self, request):
        return Response({})


class PlainApi(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({})
