from django.http import HttpResponse


def history(request):
    return HttpResponse("history")


def edit(request, id):
    return HttpResponse("edit")


def report(request):
    return HttpResponse("report")
