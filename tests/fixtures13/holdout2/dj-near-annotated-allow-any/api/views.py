from rest_framework.response import Response
from rest_framework.views import APIView

from api.mixins import PublicApiMixin


class PublicApi(PublicApiMixin, APIView):
    def get(self, request):
        return Response({})
