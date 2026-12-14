from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt, ensure_csrf_cookie, requires_csrf_token
from app.models import Note


@csrf_exempt
def deco(request):
    Note.objects.create(body="a")
    return HttpResponse("ok")


def wrapped(request):
    Note.objects.create(body="b")
    return HttpResponse("ok")


class Wrapped(View):
    def post(self, request):
        Note.objects.create(body="c")
        return HttpResponse("ok")


@method_decorator(csrf_exempt, name="dispatch")
class MethodDeco(View):
    def post(self, request):
        Note.objects.create(body="d")
        return HttpResponse("ok")


@ensure_csrf_cookie
def cookie(request):
    return HttpResponse("ok")


@requires_csrf_token
def token(request):
    return HttpResponse("ok")


def plain(request):
    Note.objects.create(body="e")
    return HttpResponse("ok")
