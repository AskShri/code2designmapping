from django.http import HttpResponse


def post_comment(request):
    if request.session.get("has_commented", False):
        return HttpResponse("again")
    request.session["has_commented"] = True
    return HttpResponse("ok")
