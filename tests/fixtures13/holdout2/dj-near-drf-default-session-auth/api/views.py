from rest_framework.views import APIView
from rest_framework.response import Response
class Me(APIView):
    def get(self, request):
        return Response({"id": request.user.id})
