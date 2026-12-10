from django.http import HttpResponse
def index(request): return HttpResponse("x")
def detail(request, pk): return HttpResponse("x")
def hook(request): return HttpResponse(request.body)
def legacy(request, pk): return HttpResponse("x")
