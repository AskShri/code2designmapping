from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse


def post_comment(request):
    # Django docs, "How to use sessions": request.session behaves like a dict
    if request.session.get("has_commented", False):
        return HttpResponse("You've already commented.")
    request.session["has_commented"] = True
    return HttpResponse("Thanks for your comment!")


def login_view(request):
    user = authenticate(request, username=request.POST["username"], password=request.POST["password"])
    if user is not None:
        login(request, user)
    return HttpResponse("ok")


def logout_view(request):
    logout(request)
    return HttpResponse("bye")


@login_required
def me(request):
    return JsonResponse({"id": request.user.id})
