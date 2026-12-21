from django.http import HttpResponse


def index(request):
    return HttpResponse("index")


def detail(request, pk):
    return HttpResponse("detail")


def legacy(request, pk):
    return HttpResponse("legacy")
