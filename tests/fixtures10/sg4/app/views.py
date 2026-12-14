from django.http import JsonResponse
from .models import *

def create(request):
    User.objects.create(name='x')
    return JsonResponse({})

def delete(request):
    User.objects.filter(id=1).delete()
    return JsonResponse({})

def update(request):
    User.objects.filter(id=1).update(name='y')
    return JsonResponse({})

def read(request):
    return JsonResponse({'n': User.objects.count()})
