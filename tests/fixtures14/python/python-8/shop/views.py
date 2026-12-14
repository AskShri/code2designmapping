from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.views import View
from rest_framework.views import APIView
from rest_framework.response import Response

from .models import Order


class OrderApi(APIView):
    def get(self, request):
        return Response({"user": request.user.id})


class AccountPage(LoginRequiredMixin, View):
    def get(self, request):
        return JsonResponse({"user": request.user.username})


def cart(request):
    return JsonResponse({"user": request.user.username, "cart": request.session.get("cart")})
