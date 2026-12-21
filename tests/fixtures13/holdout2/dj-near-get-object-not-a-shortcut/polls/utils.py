CACHE = {}


def get_object(model_or_queryset, **kwargs):
    # a cache lookup by model name: no database access
    return CACHE.get((model_or_queryset.__name__, tuple(sorted(kwargs.items()))))
