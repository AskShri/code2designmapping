"""Round 13: C# findings of the v0.11 review (csharp-1 .. csharp-12), replayed on minimal copies of the
reviewer's fixtures (tests/fixtures13/csharp/<finding-id>)."""
import os
import time
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "csharp")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {n["id"]: (n.get("logical_name") or n.get("name")) for k in ("stores", "entities", "processes", "external_systems") if k in ir for n in ir[k]}
    return {f"{e['method']} {e['path']}": {"reach": sorted({names.get(t, t) for t in e.get("reaches", [])}), "cond": e.get("conditional")}
            for e in ir["entry_points"]}


def reached(r, route):
    """Entity names a route reaches (store names may carry a technology prefix)."""
    return sorted({n.split(": ")[-1] for n in r[route]["reach"]})


def test_csharp_1_mvc_convention_prefix_only_on_controllers():
    r = routes("csharp-1")
    assert set(r) == {"GET /api/orders", "GET /status", "GET /health", "POST /webhooks/stripe", "GET /"}


def test_csharp_2_configuration_key_is_not_a_prefix():
    r = routes("csharp-2")
    assert set(r) == {"GET /orders", "GET /status", "GET /health", "POST /webhooks/stripe", "GET /"}


def test_csharp_3_swagger_after_closed_env_block_is_unconditional():
    r = routes("csharp-3")
    for p in ("/swagger/{documentName}/swagger.json", "/swagger", "/swagger/index.html", "/swagger/*"):
        assert not r["GET " + p]["cond"], p


def test_csharp_4_specification_query_includes():
    r = routes("csharp-4")
    assert reached(r, "GET /api/basket") == ["Basket", "BasketItem", "CatalogItem"]


def test_csharp_5_expression_bodied_navigation():
    r = routes("csharp-5")
    assert reached(r, "GET /api/orders/{id}") == ["Order", "OrderItem", "Product"]


def test_csharp_6_second_statement_in_env_block_is_conditional():
    r = routes("csharp-6")
    for p in ("/swagger/{documentName}/swagger.json", "/swagger", "/swagger/index.html", "/swagger/*"):
        assert r["GET " + p]["cond"] is True, p


def test_csharp_7_filtering_convention_is_not_service_wide():
    r = routes("csharp-7")
    assert "POST /account/login" in r and "POST /api/account/login" not in r


def test_csharp_8_extension_matched_by_entity_type():
    r = routes("csharp-8")
    assert reached(r, "GET /api/customers/{id}") == ["Customer"]


def test_csharp_9_bare_mediatr_request_resolves_to_callers_nested_type():
    r = routes("csharp-9")
    assert reached(r, "GET /Instructors") == ["Instructor"]
    assert reached(r, "GET /Instructors/Delete") == ["OfficeAssignment"]
    assert reached(r, "POST /Instructors/Delete") == ["CourseAssignment", "Instructor"]


def test_csharp_10_include_chain_broken_after_the_set_and_queryable_locals():
    r = routes("csharp-10")
    assert reached(r, "GET /api/orders/{id}") == ["Order", "OrderItem", "Product"]
    assert reached(r, "GET /api/orders") == ["Customer", "Order"]


def test_csharp_11_central_route_prefix_extension():
    r = routes("csharp-11")
    assert set(r) == {"GET /api/v1/users"}


def test_csharp_12_enclosing_class_map_is_linear(tmp_path):
    """6,000 classes: the enclosing-class map used to compare every class with every other class."""
    import code2design.detectors.csharp as cs
    src = tmp_path / "src" / "Dtos"
    src.mkdir(parents=True)
    (tmp_path / "src" / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
    for i in range(3000):
        (src / f"Dto{i}.cs").write_text(f"namespace App.Dtos;\n\npublic class Dto{i}\n{{\n    public int Id {{ get; set; }}\n}}\n\n"
                                        f"public class Dto{i}Validator\n{{\n    public bool Validate(Dto{i} d) => d.Id > 0;\n}}\n")
    took = []
    orig = cs._Repo.__init__

    def timed(self, idx):
        t = time.perf_counter()
        orig(self, idx)
        took.append(time.perf_counter() - t)
    cs._Repo.__init__ = timed
    try:
        analyze(str(tmp_path))
    finally:
        cs._Repo.__init__ = orig
    assert took and took[0] < 0.8, took


def test_csharp_10_navigation_collection_named_like_a_set_is_no_query():
    # verifier variant: `customer.Orders.Where(...)` on an in-memory List<Order> is not a DbSet query
    r = routes("csharp-10-near")
    assert reached(r, "POST /api/orders/summary") == []


def test_csharp_7_convention_skipping_controllers_with_if_continue_is_not_service_wide():
    # verifier variant: `if (controller.Filters.OfType<ApiControllerAttribute>().Any() == false) continue;`
    r = routes("csharp-7-ifcontinue")
    assert "GET /orders" in r and "GET /svc/orders" not in r
    # control: the same convention without the per-controller test applies everywhere
    assert "GET /svc/orders" in routes("csharp-7-unfiltered")


def test_csharp_11_extension_wraps_string_parameter_in_route_attribute():
    # verifier variant: `opts.Conventions.Insert(0, new RouteConvention(new RouteAttribute(prefix)))`
    r = routes("csharp-11-string")
    assert set(r) == {"GET /api/v1/users"}
