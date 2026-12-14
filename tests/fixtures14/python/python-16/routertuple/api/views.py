from django.http import JsonResponse
from rest_framework import viewsets
from rest_framework.response import Response


def ping(request):
    return JsonResponse({})


def a(request):
    return JsonResponse({})


def b(request):
    return JsonResponse({})


def c(request):
    return JsonResponse({})


def d(request):
    return JsonResponse({})


class ItemViewSet(viewsets.ViewSet):
    def list(self, request):
        return Response([])
