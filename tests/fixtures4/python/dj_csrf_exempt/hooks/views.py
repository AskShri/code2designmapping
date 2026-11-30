from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt, csrf_protect


@csrf_exempt
def webhook(request):
    return HttpResponse("ok")


@csrf_protect
def form(request):
    return HttpResponse("ok")
