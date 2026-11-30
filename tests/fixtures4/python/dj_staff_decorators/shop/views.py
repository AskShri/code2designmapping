from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import user_passes_test, login_required
from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAdminUser, IsAuthenticated
from rest_framework.response import Response

@staff_member_required
def staff(request):
    return JsonResponse({})

@user_passes_test(lambda u: u.is_superuser)
def su(request):
    return JsonResponse({})

@login_required
def li(request):
    return JsonResponse({})

@api_view(["GET"])
@permission_classes([IsAdminUser])
def drf_admin(request):
    return Response({})

@api_view(["GET"])
@permission_classes([IsAuthenticated])
def drf_auth(request):
    return Response({})
