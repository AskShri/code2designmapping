"""Round 14 (python): findings of the v0.12 review, replayed on the reviewer's fixtures (tests/fixtures14/python)."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "python")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: (x.get("logical_name") or x.get("name")) for k in ("stores", "entities") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {}
    for e in ir["entry_points"]:
        k = f"{e['method']} {e['path']}"
        eps.setdefault(k, []).append({"reach": sorted({names[t] for t in e.get("reaches", []) if t in names}),
                                      "controls": sorted(ctl[c]["kind"] for c in e.get("controls", []) if c in ctl),
                                      "conditional": bool(e.get("conditional"))})
    stores = sorted(x.get("logical_name") or x.get("name") for x in ir["stores"])
    return eps, stores, facts


def reach(eps, key):
    assert key in eps, key
    return sorted({t for e in eps[key] for t in e["reach"]})


def _mk(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


# ---------------------------------------------------------------- Django admin

def test_python_1_reregistered_user_admin_keeps_the_user_pages():
    """admin.site.unregister(User); admin.site.register(User, StaffUserAdmin): /admin/auth/user stays."""
    eps, stores, _f = run("python-1")
    for k in ("GET /admin/auth/user", "POST /admin/auth/user/add", "GET /admin/auth/user/{object_id}/change",
              "POST /admin/auth/user/{object_id}/delete", "GET /admin/auth/user/{object_id}/history"):
        assert eps[k][0]["controls"] == ["authn"], k
    assert {"auth_user", "auth_user_groups", "auth_user_user_permissions"} <= set(reach(eps, "GET /admin/auth/user"))
    assert "auth_user_user_permissions" in stores
    assert "GET /admin/blog/post" in eps


def test_python_1_unregister_without_register_drops_the_model(tmp_path):
    root = _mk(tmp_path, {
        "requirements.txt": "Django==4.2\n",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\nINSTALLED_APPS = ['django.contrib.admin', 'django.contrib.auth', 'django.contrib.sessions', 'blog']\n"
                            "MIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware']\n",
        "proj/urls.py": "from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path('admin/', admin.site.urls)]\n",
        "blog/admin.py": "from django.contrib import admin\nfrom django.contrib.auth.models import Group\nadmin.site.unregister(Group)\n",
    })
    idx, facts, cg, ir = analyze(root)
    keys = {f"{e['method']} {e['path']}" for e in ir["entry_points"]}
    assert "GET /admin/auth/user" in keys and not [k for k in keys if "/auth/group" in k]


def test_python_2_user_admin_password_page():
    eps, _s, _f = run("python-2/default")
    assert eps["GET /admin/auth/user/{object_id}/password"][0]["controls"] == ["authn"]
    assert "auth_user" in reach(eps, "POST /admin/auth/user/{object_id}/password")
    assert "django_admin_log" in reach(eps, "POST /admin/auth/user/{object_id}/password")
    assert not [k for k in eps if k.endswith("/password") and "/blog/" in k]       # a plain ModelAdmin has none


def test_python_2_swapped_user_model_with_a_user_admin_subclass():
    eps, _s, _f = run("python-2/swapped")
    assert "blog_author" in reach(eps, "POST /admin/blog/author/{object_id}/password")
    assert "GET /admin/blog/post/{object_id}/password" not in eps


def test_python_3_django_version_from_poetry_inline_table_and_upper_bound():
    for fx in ("python-3/poetry", "python-3/lt5"):
        eps, _s, _f = run(fx)
        assert "GET /admin/logout" in eps and "POST /admin/logout" in eps, fx


def test_python_3_unknown_version_keeps_get_logout_and_lock_file_pins_it(tmp_path):
    files = {
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\nINSTALLED_APPS = ['django.contrib.admin', 'django.contrib.auth']\n",
        "proj/urls.py": "from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path('admin/', admin.site.urls)]\n",
    }
    unpinned = _mk(tmp_path / "a", dict(files, **{"requirements.txt": "Django\n"}))
    keys = {f"{e['method']} {e['path']}" for e in analyze(unpinned)[3]["entry_points"]}
    assert {"GET /admin/logout", "POST /admin/logout"} <= keys
    locked = _mk(tmp_path / "b", dict(files, **{"pyproject.toml": "[tool.poetry.dependencies]\ndjango = \"*\"\n",
                                                "poetry.lock": "[[package]]\nname = \"django\"\nversion = \"5.1.2\"\n"}))
    keys = {f"{e['method']} {e['path']}" for e in analyze(locked)[3]["entry_points"]}
    assert "POST /admin/logout" in keys and "GET /admin/logout" not in keys
    setup = _mk(tmp_path / "c", dict(files, **{"setup.cfg": "[options]\ninstall_requires =\n    Django>=5.0,<6\n"}))
    keys = {f"{e['method']} {e['path']}" for e in analyze(setup)[3]["entry_points"]}
    assert "POST /admin/logout" in keys and "GET /admin/logout" not in keys


def test_python_4_contrib_sites_and_drf_authtoken_admins():
    eps, stores, _f = run("python-4")
    assert "django_site" in reach(eps, "GET /admin/sites/site")
    assert "authtoken_token" in reach(eps, "GET /admin/authtoken/tokenproxy")
    assert eps["POST /admin/authtoken/tokenproxy/{object_id}/delete"][0]["controls"] == ["authn"]
    assert "GET /admin/sites" in eps and "GET /admin/authtoken" in eps
    assert {"django_site", "authtoken_token"} <= set(stores)


def test_python_5_custom_admin_site_mount_is_a_full_admin():
    eps, stores, _f = run("python-5")
    assert "ANY /backoffice" not in eps
    assert eps["GET /backoffice/login"][0]["controls"] == []
    for k in ("GET /backoffice", "GET /backoffice/blog/post", "POST /backoffice/blog/post/{object_id}/change"):
        assert eps[k][0]["controls"] == ["authn"], k
    assert {"blog_post", "django_session", "auth_user"} <= set(reach(eps, "GET /backoffice/blog/post"))
    assert "django_admin_log" in reach(eps, "POST /backoffice/blog/post/add")
    assert not [k for k in eps if "/backoffice/auth/" in k]          # a new AdminSite has only its own registrations


def test_python_5_existing_custom_site_fixture_is_served_at_its_own_mount():
    """tests/fixtures13/holdout2/dj-admin-custom-site mounts editor_site.urls at /editor/."""
    idx, facts, cg, ir = analyze(os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2", "dj-admin-custom-site"))
    keys = {f"{e['method']} {e['path']}" for e in ir["entry_points"]}
    assert {"GET /editor/blog/post", "GET /editor/blog/note"} <= keys
    assert not [k for k in keys if k.split(" ")[1].startswith("/admin/blog")]


def test_python_6_same_model_name_in_two_apps_admin():
    eps, stores, _f = run("python-6/admin")
    assert reach(eps, "GET /admin/blog/tag") and "blog_tag" in reach(eps, "GET /admin/blog/tag")
    assert "shop_tag" in reach(eps, "GET /admin/shop/tag") and "blog_tag" not in reach(eps, "GET /admin/shop/tag")
    assert {"blog_tag", "shop_tag"} <= set(stores)


def test_python_6_same_model_name_resolves_through_the_import():
    eps, stores, _f = run("python-6/views")
    assert reach(eps, "ANY /blog/tags") == ["blog_tag"]
    assert {"blog_tag", "shop_tag"} <= set(stores)


def test_python_7_swapped_user_without_permissions_mixin_has_no_groups_table():
    eps, stores, _f = run("python-7")
    assert "shop_customer_groups" not in stores
    assert "shop_customer_groups" not in reach(eps, "POST /admin/auth/group/{object_id}/delete")
    assert "GET /admin/auth/group" in eps


# ---------------------------------------------------------------- sessions

def test_python_8_plain_django_view_in_a_drf_module_reads_the_session():
    eps, _s, _f = run("python-8")
    assert reach(eps, "GET /account") == ["auth_user", "django_session"]
    assert reach(eps, "GET /api/orders") == ["auth_user"]           # TokenAuthentication only: no session


def test_python_20_starlette_session_is_not_the_django_session():
    eps, _s, _f = run("python-20")
    assert reach(eps, "GET /visits") == []
    assert "django_session" in reach(eps, "ANY /cart")


# ---------------------------------------------------------------- Celery

def test_python_9_same_named_task_in_another_module_keeps_the_default_queue():
    eps, _s, _f = run("python-9")
    assert reach(eps, "ANY /resync") == ["celery"]


def test_python_10_send_task_is_routed_by_task_name():
    eps, _s, _f = run("python-10")
    assert reach(eps, "ANY /remote") == ["feeds"]


def test_python_11_ignore_result_task_writes_no_result_row():
    eps, _s, _f = run("python-11")
    assert "django_celery_results_taskresult" not in reach(eps, "TASK cleanup")
    assert any("django_celery_results_taskresult" in e["reach"] for e in eps["TASK sync"])


def test_python_11_global_ignore_result_and_explicit_override(tmp_path):
    root = _mk(tmp_path, {
        "proj/celery.py": "from celery import Celery\napp = Celery('proj')\n",
        "proj/settings.py": "CELERY_BROKER_URL = 'redis://r:6379/0'\nCELERY_RESULT_BACKEND = 'django-db'\nCELERY_TASK_IGNORE_RESULT = True\n",
        "proj/tasks.py": "from celery import shared_task\n\n\n@shared_task\ndef a():\n    pass\n\n\n@shared_task(ignore_result=False)\ndef b():\n    pass\n",
    })
    idx, facts, cg, ir = analyze(root)
    names = {x["id"]: x.get("logical_name") or x.get("name") for x in ir["stores"]}
    r = {e["path"]: {names.get(t) for t in e.get("reaches", [])} for e in ir["entry_points"] if e["method"] == "TASK"}
    assert "django_celery_results_taskresult" not in r["a"]
    assert "django_celery_results_taskresult" in r["b"]


# ---------------------------------------------------------------- stores

def test_python_12_aiosql_loaders_are_scoped_to_their_module():
    eps, stores, _f = run("python-12")
    assert reach(eps, "GET /users/{user_id}") == ["users"]
    assert reach(eps, "GET /orders/{order_id}") == ["orders"]
    assert reach(eps, "GET /totals") == ["orders"]
    assert {"users", "orders"} <= set(stores)


def test_python_13_mixin_save_with_arguments_and_update_write_the_callers_table():
    eps, _s, facts = run("python-13")
    assert "articles" in reach(eps, "POST /api/articles/{id}/hide")
    assert "articles" in reach(eps, "PUT /api/articles/{id}")
    writes = {(f["evidence"][0]["start_line"], f.get("method")) for f in facts.by_kind("store_access")
              if f["file"] == "app/views.py" and f.get("operation") == "write" and f.get("logical_name") == "articles"}
    assert any(m == "save" for _l, m in writes) and any(m == "update" for _l, m in writes)


def test_python_14_get_object_or_404_with_a_manager():
    eps, _s, _f = run("python-14")
    for k in ("ANY /manager/{pk}", "ANY /custom/{pk}", "ANY /list/{pk}", "ANY /model/{pk}", "ANY /queryset/{pk}"):
        assert reach(eps, k) == ["blog_post"], k


# ---------------------------------------------------------------- outbound HTTP

def test_python_15_class_constant_with_a_path_appended():
    _e, _s, facts = run("python-15")
    hosts = {f["evidence"][0]["start_line"]: f.get("host") for f in facts.by_kind("outbound_call")}
    assert hosts[16] == hosts[19] == hosts[22] == hosts[25] == "search.example.com"
    assert hosts[53] == "billing.example.com"


# ---------------------------------------------------------------- URL lists

def test_python_16_router_urls_in_a_namespace_tuple():
    eps, _s, _f = run("python-16/routertuple")
    assert "GET /api/v4/things" in eps and "GET /api/v5/things" in eps


def test_python_16_imported_list_variables_keep_their_prefix():
    eps, _s, _f = run("python-16/imported")
    assert {"ANY /api/v1/c", "ANY /api/v2/d"} <= set(eps)
    assert "ANY /c" not in eps and "ANY /d" not in eps


def test_python_16_list_extended_with_plus_equals_stays_under_the_prefix():
    eps, _s, _f = run("python-16/concat")
    assert {"ANY /local/a", "ANY /local/b"} <= set(eps)
    assert "ANY /b" not in eps and "ANY /a" not in eps


def test_python_16_list_built_by_concatenation(tmp_path):
    root = _mk(tmp_path, {
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/views.py": "def a(request):\n    pass\n\n\ndef b(request):\n    pass\n\n\ndef c(request):\n    pass\n",
        "proj/urls.py": "from django.urls import path, include\nfrom . import views\n\nbase = [path('c/', views.c)]\n"
                        "local_patterns = [path('a/', views.a)] + [path('b/', views.b)] + base\n\n"
                        "urlpatterns = [path('local/', include(local_patterns))]\n",
    })
    keys = {f"{e['method']} {e['path']}" for e in analyze(root)[3]["entry_points"]}
    assert {"ANY /local/a", "ANY /local/b", "ANY /local/c"} <= keys
    assert not {"ANY /a", "ANY /b", "ANY /c"} & keys


# ---------------------------------------------------------------- provided Django routes

def test_python_17_provided_routes_inside_an_included_list_join_the_prefix():
    eps, _s, _f = run("python-17/internal")
    assert "GET /internal/__debug__/render_panel" in eps and "POST /internal/__debug__/sql_select" in eps
    assert "GET /internal/api" in eps and "GET /internal/api/items" in eps
    assert not [k for k in eps if k.split(" ")[1].startswith(("/__debug__", "/api"))]


def test_python_17_versioned_api_root_and_nested_debug_toolbar():
    eps, _s, _f = run("python-17/debug-nested")
    assert "GET /api/v1" in eps and "GET /api/v1/items" in eps and "GET /v1" not in eps
    assert "GET /dev/__debug__/render_panel" in eps and "GET /__debug__/render_panel" not in eps


def test_python_18_debug_only_routes_are_conditional():
    eps, _s, _f = run("python-18")
    for k in ("GET /__debug__/render_panel", "POST /__debug__/sql_select", "GET /media/{path}"):
        assert all(e["conditional"] for e in eps[k]), k


def test_python_18_debug_toolbar_under_debug_with_debug_off_is_not_listed(tmp_path):
    root = _mk(tmp_path, {
        "proj/settings.py": "DEBUG = False\nINSTALLED_APPS = ['debug_toolbar']\nROOT_URLCONF = 'proj.urls'\n",
        "proj/views.py": "def home(request):\n    pass\n",
        "proj/urls.py": "from django.conf import settings\nfrom django.urls import include, path\nfrom . import views\n\n"
                        "urlpatterns = [path('', views.home)]\n\nif settings.DEBUG:\n"
                        "    urlpatterns += [path('__debug__/', include('debug_toolbar.urls'))]\n",
    })
    keys = {f"{e['method']} {e['path']}" for e in analyze(root)[3]["entry_points"]}
    assert not [k for k in keys if "__debug__" in k]


# ---------------------------------------------------------------- FastAPI

def test_python_19_qualified_annotated_parameters():
    eps, _s, _f = run("python-19")
    assert reach(eps, "GET /items") == ["items"]
    assert reach(eps, "GET /items-t") == ["items"]
    assert reach(eps, "GET /items-te") == ["items"]


# ---------------------------------------------------------------- verifier variants (round 14, second pass)

def test_python_5_site_that_overrides_has_permission_is_not_reported_as_staff_only():
    """class OpenSite(AdminSite): def has_permission(...): return True -- the staff session is only conditional."""
    idx, facts, cg, ir = analyze(os.path.join(FX, "python-5-verify", "hasperm"))
    ctls = [c for c in ir["controls"] if c["name"] == "django admin staff session"]
    assert ctls and all(c.get("conditional") for c in ctls)
    eps = {f"{e['method']} {e['path']}": e for e in ir["entry_points"]}
    assert "GET /backoffice/blog/post" in eps


def test_python_5_default_site_replaced_through_admin_config(tmp_path):
    root = _mk(tmp_path, {
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\nINSTALLED_APPS = ['proj.apps.MyAdminConfig', 'django.contrib.auth', 'django.contrib.sessions', 'blog']\n"
                            "MIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware']\n",
        "proj/apps.py": "from django.contrib.admin.apps import AdminConfig\n\n\nclass MyAdminConfig(AdminConfig):\n    default_site = 'proj.admin.OpenSite'\n",
        "proj/admin.py": "from django.contrib import admin\n\n\nclass OpenSite(admin.AdminSite):\n    def has_permission(self, request):\n        return request.user.is_active\n",
        "proj/urls.py": "from django.contrib import admin\nfrom django.urls import path\nurlpatterns = [path('admin/', admin.site.urls)]\n",
    })
    ir = analyze(root)[3]
    ctls = [c for c in ir["controls"] if c["name"] == "django admin staff session"]
    assert ctls and all(c.get("conditional") for c in ctls)


def test_python_5_plain_custom_site_keeps_the_unconditional_control():
    idx, facts, cg, ir = analyze(os.path.join(FX, "python-5"))
    ctls = [c for c in ir["controls"] if c["name"] == "django admin staff session"]
    assert ctls and not any(c.get("conditional") for c in ctls)


def test_python_18_debug_turned_on_in_a_branch_keeps_the_toolbar_routes():
    for fx in ("envtoggle", "localsettings"):
        eps, _s, _f = run(os.path.join("python-18-verify", fx))
        for k in ("GET /__debug__/render_panel", "POST /__debug__/sql_select", "POST /__debug__/sql_explain"):
            assert k in eps and all(e["conditional"] for e in eps[k]), (fx, k)


def test_python_16_imported_list_concatenated_with_router_urls():
    """api_patterns = [path("c/", ...)] + router.urls, include(api_patterns) under api/v1/."""
    eps, _s, _f = run(os.path.join("python-16-verify", "routerconcat"))
    assert {"ANY /api/v1/c", "GET /api/v1/items", "GET /api/v1"} <= set(eps)
    assert not {"ANY /c", "GET /items", "GET /"} & set(eps)


def test_python_17_router_root_only_where_it_is_mounted():
    eps, _s, _f = run(os.path.join("python-16-verify", "routerconcat"))
    assert "GET /" not in eps and "GET /api/v4" in eps


def test_python_2_swapped_user_registered_with_the_library_user_admin():
    eps, _s, _f = run(os.path.join("python-2-verify", "libuseradmin"))
    assert "GET /admin/blog/author/{object_id}/password" in eps
    assert eps["POST /admin/blog/author/{object_id}/password"][0]["controls"] == ["authn"]


def test_python_6_app_label_string_reference_wins_over_the_own_file_model():
    eps, _s, _f = run(os.path.join("python-6-verify", "applabel"))
    assert "shop_tag" in reach(eps, "GET /admin/blog/entry") and "blog_tag" not in reach(eps, "GET /admin/blog/entry")
    assert "blog_entry" in reach(eps, "GET /admin/shop/tag/{object_id}/delete")
    assert "blog_entry" not in reach(eps, "GET /admin/blog/tag/{object_id}/delete")
