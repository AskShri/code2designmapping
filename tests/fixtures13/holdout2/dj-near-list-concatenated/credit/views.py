from django.http import HttpResponse


def history(request):
    return HttpResponse("h")


def report(request):
    return HttpResponse("r")
