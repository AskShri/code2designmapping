from django.http import HttpResponse

from .models import Question
from .utils import get_object


def detail_cached(request, question_id):
    question = get_object(Question, pk=question_id)
    return HttpResponse(str(question))
