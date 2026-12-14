from rest_framework import generics
from rest_framework.views import APIView
from rest_framework.response import Response
from .models import User, Profile, Audit, Article
from .serializers import UserSerializer, ArticleSerializer

class AView(generics.GenericAPIView):
    serializer_class = UserSerializer

    def post(self, request):
        serializer = ArticleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({})

class BView(generics.ListAPIView):
    serializer_class = ArticleSerializer
    queryset = Article.objects.all()
