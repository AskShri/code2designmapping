"""Round 13: root causes of the misses on the second hold-out round, Django (holdout2-django-styleguide).
Each cause is replayed on a minimal fixture (tests/fixtures13/holdout2/dj-*), with a near-miss fixture that must
not trigger it."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": ([ctl[c]["kind"] for c in e["controls"]], sorted(names[x] for x in e["reaches"]))
            for e in ir["entry_points"]}, ir


def stores(ir):
    return sorted(s["name"] for s in ir["stores"])


def test_admin_lists_the_site_and_model_admin_urls_with_their_tables():
    """Cause 0: admin.site.urls is AdminSite.get_urls() plus ModelAdmin.get_urls() of each registered model."""
    r, ir = routes("dj-django-admin-model-urls")
    assert "ANY /admin" not in r and "ANY /admin/login" not in r
    assert r["GET /admin/login"][0] == [] and r["POST /admin/login"][0] == []          # the login page is public
    for k in ("GET /admin", "POST /admin/logout", "GET /admin/password_change", "GET /admin/jsi18n", "GET /admin/autocomplete",
              "GET /admin/polls", "GET /admin/polls/question", "POST /admin/polls/question/add", "GET /admin/polls/question/{object_id}/change",
              "POST /admin/polls/question/{object_id}/delete", "GET /admin/polls/question/{object_id}/history", "GET /admin/auth/group"):
        assert r[k][0] == ["authn"], k
    assert "GET /admin/logout" not in r                                                # Django 5: POST only
    assert not [k for k in r if "/polls/choice" in k]                                  # Choice is not registered
    assert "Postgres: django_admin_log" in r["GET /admin"][1]
    assert {"Postgres: django_session", "Postgres: auth_user"} <= set(r["GET /admin/login"][1])
    assert "Postgres: polls_question" in r["GET /admin/polls/question"][1]
    assert "Postgres: django_admin_log" in r["POST /admin/polls/question/add"][1]
    assert "Postgres: django_admin_log" not in r["GET /admin/polls/question/add"][1]
    assert "Postgres: polls_choice" in r["POST /admin/polls/question/{object_id}/delete"][1]       # cascaded rows
    assert "Postgres: django_content_type" in r["GET /admin/polls/question/{object_id}/history"][1]
    assert {"Postgres: auth_group", "Postgres: auth_permission"} <= set(r["GET /admin/auth/group"][1])


def test_near_miss_admin_registrations_without_the_admin_mounted():
    r, _ir = routes("dj-near-admin-not-mounted")
    assert not [k for k in r if "/admin" in k]


def test_include_of_an_inline_list_tuple_or_list_variable_joins_the_prefix():
    """Cause 2: include([...]), include(([...], "ns")) and include(module_level_list)."""
    r, _ir = routes("dj-nested-include-list-prefix")
    assert set(r) == {"ANY /credit/history", "ANY /credit/{id}/edit", "ANY /credit/ns/report", "ANY /credit/extra/reports"}


def test_near_miss_a_concatenated_list_stays_at_the_urlconf_level():
    r, _ir = routes("dj-near-list-concatenated")
    assert set(r) == {"ANY /credit/history", "ANY /credit/reports"}


def test_debug_toolbar_urls_are_provided_routes():
    """Cause 10: path("__debug__/", include("debug_toolbar.urls"))."""
    r, _ir = routes("dj-debug-toolbar-provided-routes")
    assert {"GET /__debug__/render_panel", "POST /__debug__/sql_select", "POST /__debug__/sql_explain", "POST /__debug__/sql_profile",
            "GET /__debug__/template_source", "GET /__debug__/history_sidebar", "GET /__debug__/history_refresh"} <= set(r)
    assert r["GET /__debug__/render_panel"][0] == []


def test_near_miss_debug_toolbar_installed_but_not_routed():
    r, _ir = routes("dj-near-debug-toolbar-not-routed")
    assert not [k for k in r if "__debug__" in k]


def test_celery_broker_default_queue_and_django_db_result_backend():
    """Cause 13: amqp broker -> RabbitMQ queue 'celery'; result_backend 'django-db' -> every task writes taskresult."""
    r, ir = routes("dj-celery-broker-queue-and-result-backend")
    assert "RabbitMQ: celery" in stores(ir) and "RabbitMQ" not in stores(ir)
    assert "Postgres: django_celery_results_taskresult" in r["TASK count_widgets"][1]


def test_near_miss_celery_redis_result_backend_and_named_queue():
    r, ir = routes("dj-near-celery-redis-backend")
    assert "Redis: jobs" in stores(ir)
    assert not [s for s in stores(ir) if "taskresult" in s]
    assert r["TASK count_widgets"][1] == ["Postgres: demoapp_widget"]


def test_django_db_sessions_and_the_auth_user_are_stores():
    """Cause 17: request.session is not an ORM session; the db session backend stores it in django_session."""
    r, ir = routes("dj-django-session-store")
    assert "Postgres" not in stores(ir) and "Postgres (table unresolved)" not in stores(ir)
    assert r["ANY /shop/comment"][1] == ["Postgres: django_session"]
    assert r["ANY /shop/login"][1] == ["Postgres: auth_user", "Postgres: django_session"]
    assert r["ANY /shop/me"][1] == ["Postgres: auth_user", "Postgres: django_session"]


def test_near_miss_signed_cookie_sessions_have_no_session_table():
    r, ir = routes("dj-near-session-signed-cookies")
    assert r["ANY /shop/comment"][1] == []
    assert not [s for s in stores(ir) if s.startswith("Postgres")]


def test_http_url_in_a_class_constant_names_the_host():
    """Cause 25: requests.post(self.TOKEN_URL) with TOKEN_URL a class-level literal."""
    r, ir = routes("dj-http-url-in-class-constant")
    ents = sorted(e["name"] for e in ir["entities"])
    assert "oauth2.googleapis.com" in ents and "www.googleapis.com" in ents
    assert not [e for e in ents if "Unresolved" in e]


def test_near_miss_class_constant_from_the_environment_stays_unresolved():
    r, ir = routes("dj-near-url-from-environment")
    assert not [e for e in ir["entities"] if "googleapis" in e["name"]]


def test_get_object_or_404_and_a_helper_that_forwards_the_model():
    """Cause 26: get_object_or_404(Model), get_list_or_404(Model), get_object(Model) wrapping get_object_or_404."""
    r, _ir = routes("dj-get-object-or-404-model-arg")
    assert r["ANY /polls/{question_id}"][1] == ["Postgres: polls_question"]
    assert r["ANY /polls/{question_id}/choices"][1] == ["Postgres: polls_choice"]
    assert r["ANY /polls/{question_id}/wrapped"][1] == ["Postgres: polls_question"]


def test_near_miss_a_helper_named_get_object_that_does_not_query():
    r, _ir = routes("dj-near-get-object-not-a-shortcut")
    assert r["ANY /polls/{question_id}/cached"][1] == []


def test_static_media_and_whitenoise_routes():
    """Cause 27: + static(settings.MEDIA_URL, ...) under DEBUG, and WhiteNoiseMiddleware's STATIC_URL."""
    r, _ir = routes("dj-static-media-serving-routes")
    assert "GET /media/{path}" in r and "GET /static/{path}" in r


def test_near_miss_static_without_debug_or_whitenoise():
    r, _ir = routes("dj-near-static-debug-off")
    assert set(r) == {"ANY /pages"}


def test_model_in_a_subpackage_takes_the_containing_app_label():
    """Cause 28: blog/tagging/models.py belongs to the installed app 'blog'."""
    _r, ir = routes("dj-django-app-label-subpackage-models")
    assert stores(ir) == ["Postgres: blog_tag"]


def test_near_miss_subpackage_that_is_its_own_app_uses_its_label():
    _r, ir = routes("dj-near-subpackage-own-app")
    assert stores(ir) == ["Postgres: tags_tag"]


def test_annotated_permission_classes_are_read():
    """Cause 31: `permission_classes: Sequence[...] = (IsAuthenticated,)` in a mixin."""
    r, _ir = routes("dj-annotated-permission-classes")
    assert r["GET /api/me"][0] == ["authn"] and r["GET /api/profile"][0] == ["authn"] and r["GET /api/plain"][0] == ["authn"]


def test_near_miss_annotated_allow_any_is_public():
    r, _ir = routes("dj-near-annotated-allow-any")
    assert r["GET /api/public"][0] == []


# ---------------------------------------------------------------- verifier variants (second pass)

def test_admin_register_on_a_custom_site_is_not_the_default_admin():
    """Cause 0: @admin.register(Model, site=other) and other.register(Model) target another AdminSite."""
    r, _ir = routes("dj-admin-custom-site")
    assert "GET /admin" in r
    assert not [k for k in r if k.split(" ")[1].startswith("/admin/blog")]


def test_near_miss_admin_register_with_site_admin_site_is_the_default():
    r, _ir = routes("dj-near-admin-explicit-default-site")
    assert "Postgres: blog_post" in r["GET /admin/blog/post"][1]


def test_django_version_is_read_after_similar_names_and_from_poetry():
    """Cause 0: django-environ / djangorestframework lines are not the Django pin; Poetry `django = "^4.2"` is."""
    for fx in ("dj-django-version-after-similar-name", "dj-django-version-poetry", "dj-django-version-range-after-drf"):
        r, _ir = routes(fx)
        assert "GET /backoffice/staff/admin/logout" in r, fx           # Django 4.x serves logout on GET too
        assert "POST /backoffice/staff/admin/logout" in r, fx


def test_near_miss_django_5_after_a_similar_name_is_post_only_logout():
    r, _ir = routes("dj-near-django-5-after-similar-name")
    assert "POST /backoffice/staff/admin/logout" in r and "GET /backoffice/staff/admin/logout" not in r


def test_drf_request_user_with_jwt_only_does_not_read_the_session():
    """Cause 17: in a DRF view request.user comes from the authentication classes, not the session middleware."""
    r, ir = routes("dj-drf-jwt-no-session")
    assert r["GET /me"][1] == ["Postgres: auth_user"]
    assert "Postgres: django_session" not in stores(ir)


def test_near_miss_drf_default_authentication_uses_the_session():
    r, _ir = routes("dj-near-drf-default-session-auth")
    assert r["GET /me"][1] == ["Postgres: auth_user", "Postgres: django_session"]


def test_celery_task_queue_routing():
    """Cause 13: @app.task(queue=...), task_routes and apply_async(queue=...) publish to their own queue."""
    r, ir = routes("dj-celery-task-queue-routing")
    assert r["ANY /go"][1] == ["Redis: default", "Redis: emails"]
    assert r["ANY /rush"][1] == ["Redis: priority"]
    assert r["ANY /monthly"][1] == ["Redis: reports"]
    assert r["ANY /other"][1] == []
    assert {"Redis: emails", "Redis: reports", "Redis: priority"} <= set(stores(ir))


def test_near_miss_celery_route_for_another_task_keeps_the_default_queue():
    r, ir = routes("dj-near-celery-route-for-another-task")
    assert r["ANY /go"][1] == ["Redis: default"]
    assert stores(ir) == ["Redis: default"]


def _hosts(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    return {f["evidence"][0]["start_line"]: f.get("host") for f in facts.by_kind("outbound_call")}


def test_http_url_name_shadowed_by_a_local_is_not_the_module_constant():
    """Cause 25: a local assignment in the function shadows the module-level literal."""
    h = _hosts("dj-http-const-shadowed")
    assert h[9] == "api.stripe.com" and h[7] == "login.example.org" and h[11] == "login.example.org"
    assert h[14] != "api.stripe.com"


def test_near_miss_module_constant_compared_and_used_resolves():
    h = _hosts("dj-near-http-const-not-shadowed")
    assert h[7] == "api.stripe.com"


def _mk(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


def test_django_1_admin_has_no_autocomplete_and_accepts_get_logout(tmp_path):
    """The dev-set django-realworld pins Django 1.10: autocomplete_view arrived in 2.0, logout took any method before 5.0."""
    root = _mk(tmp_path, {
        "requirements.txt": "Django==1.10.5\n",
        "proj/settings.py": "INSTALLED_APPS = ['django.contrib.admin', 'django.contrib.auth', 'django.contrib.sessions']\n"
                            "MIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware']\n",
        "proj/urls.py": "from django.conf.urls import url\nfrom django.contrib import admin\nurlpatterns = [url(r'^admin/', admin.site.urls)]\n",
    })
    idx, facts, cg, ir = analyze(root)
    eps = {f"{e['method']} {e['path']}" for e in ir["entry_points"]}
    assert "GET /admin/logout" in eps and "GET /admin/jsi18n" in eps
    assert "GET /admin/autocomplete" not in eps


def test_request_user_in_a_drf_serializer_uses_the_drf_authenticators(tmp_path):
    """JWT-only DRF settings: request.user in a serializer and `request.user = None` in the authenticator read no session."""
    root = _mk(tmp_path, {
        "requirements.txt": "Django==4.2\ndjangorestframework==3.14\n",
        "proj/settings.py": "INSTALLED_APPS = ['django.contrib.auth', 'django.contrib.sessions', 'rest_framework', 'app']\n"
                            "MIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware', 'django.contrib.auth.middleware.AuthenticationMiddleware']\n"
                            "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': ('app.backends.JWTAuthentication',)}\n",
        "app/backends.py": "from rest_framework import authentication\nclass JWTAuthentication(authentication.BaseAuthentication):\n"
                           "    def authenticate(self, request):\n        request.user = None\n        return None\n",
        "app/serializers.py": "from rest_framework import serializers\nclass S(serializers.Serializer):\n"
                              "    def get_me(self, obj):\n        request = self.context.get('request')\n        return request.user.username\n",
        "app/views.py": "from django.http import JsonResponse\ndef me(request):\n    return JsonResponse({'u': request.user.username})\n",
    })
    idx, facts, cg, ir = analyze(root)
    sess = {f["file"] for f in facts.by_kind("store_access") if f.get("logical_name") == "django_session"}
    assert "app/serializers.py" not in sess and "app/backends.py" not in sess
    assert "app/views.py" in sess                                  # near miss: a plain Django view uses the session middleware
