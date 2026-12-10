from django.http import HttpResponse
from django.shortcuts import get_list_or_404, get_object_or_404

from .models import Choice, Question
from .utils import get_object


def detail(request, question_id):
    # Django tutorial part 3
    question = get_object_or_404(Question, pk=question_id)
    return HttpResponse(question.question_text)


def choices(request, question_id):
    items = get_list_or_404(Choice, question_id=question_id)
    return HttpResponse(len(items))


def detail_wrapped(request, question_id):
    question = get_object(Question, pk=question_id)
    return HttpResponse(question.question_text if question else "")
