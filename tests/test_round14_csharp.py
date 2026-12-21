"""Round 14: C# findings of the v0.12 review (csharp-1 .. csharp-22), replayed on minimal copies of the
reviewer's fixtures (tests/fixtures14/csharp/<finding-id>)."""
import os
import time
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "csharp")


def run(name):
    return analyze(os.path.join(FX, name))


def routes(name):
    idx, facts, cg, ir = run(name)
    names = {n["id"]: (n.get("logical_name") or n.get("name")) for k in ("stores", "entities", "processes", "external_systems") if k in ir for n in ir[k]}
    ctl = {c["id"]: c for c in ir.get("controls", [])}
    return {f"{e['method']} {e['path']}": {"reach": sorted({names.get(t, t).split(": ")[-1] for t in e.get("reaches", [])}),
                                            "controls": sorted(ctl[c]["name"] for c in e.get("controls", []) if c in ctl),
                                            "cond": e.get("conditional")}
            for e in ir["entry_points"]}


def stores(name):
    ir = run(name)[3]
    return sorted(s["name"].split(": ")[-1] for s in ir["stores"])


def calls(name):
    facts = run(name)[1]
    return {(a["file"].split("/")[-1], a["line"], a["target_symbol"]) for a in facts.by_kind("call_edge")}


def accesses(name):
    facts = run(name)[1]
    return [(a["file"].split("/")[-1], a["evidence"][0]["start_line"], a["operation"], a.get("logical_name"), a.get("method"))
            for a in facts.by_kind("store_access") if a["operation"] in ("read", "write")]


def test_csharp_1_static_files_before_use_authorization_are_public():
    r = routes("csharp-1")
    assert r["GET *"]["controls"] == []
    assert r["GET /api/orders"]["controls"] == ["authorization fallback policy"]


def test_csharp_2_named_policy_is_no_fallback_policy():
    r = routes("csharp-2")
    assert r["GET /api/public"]["controls"] == []
    assert "authorization fallback policy" not in r["DELETE /api/users/{id}"]["controls"]
    assert r["DELETE /api/users/{id}"]["controls"]


def test_csharp_3_static_request_path_and_fallback_options_overload():
    r = routes("csharp-3")
    assert set(r) == {"GET /assets/*", "GET *", "GET /api/orders"}


def test_csharp_4_pipeline_behaviour_stays_in_its_service():
    r = routes("csharp-4")
    assert r["GET /catalog/items"]["reach"] == ["CatalogItem"]
    assert r["GET /ordering/items"]["reach"] == ["OrderingItem", "OutboxMessage"]


def test_csharp_5_constrained_open_behaviour_only_for_matching_requests():
    r = routes("csharp-5")
    assert r["GET /products"]["reach"] == ["Product"]
    assert r["DELETE /products/{id}"]["reach"] == ["Product"]
    assert r["PUT /products/{id}"]["reach"] == ["AuditEntry", "Product"]


def test_csharp_6_send_variable_typed_by_own_method():
    c = calls("csharp-6")
    assert ("ProductsController.cs", 25, "RenameProductHandler.Handle") in c
    assert ("ProductsController.cs", 25, "DeleteProductHandler.Handle") not in c
    assert ("ProductsController.cs", 18, "DeleteProductHandler.Handle") in c


def test_csharp_7_on_delete_bound_to_its_own_relationship():
    fwd = routes("csharp-7/forward")
    assert fwd["DELETE /api/articles/{id}"]["reach"] == ["Article", "Comment"]
    assert fwd["DELETE /api/authors/{id}"]["reach"] == ["Author"]
    rev = routes("csharp-7/reverse")
    assert rev["DELETE /api/articles/{id}"]["reach"] == ["Article"]
    assert rev["DELETE /api/authors/{id}"]["reach"] == ["Author", "Comment"]
    ctl = routes("csharp-7/control")
    assert ctl["DELETE /api/articles/{id}"]["reach"] == ["Article", "Comment"]


def test_csharp_8_model_wide_restrict_switches_off_cascade():
    r = routes("csharp-8")
    assert r["DELETE /api/articles/{id}"]["reach"] == ["Article"]


def _gen_perf(out, n, m):
    """A synthetic EF Core repository: n entities in a parent -> child chain and m service classes."""
    os.makedirs(os.path.join(out, "src/App/Entities")); os.makedirs(os.path.join(out, "src/App/Services"))
    open(os.path.join(out, "src/App/App.csproj"), "w").write('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
    sets = []
    for i in range(n):
        child = f"public List<Entity{i+1}> Children {{ get; set; }}" if i + 1 < n else ""
        parent = f"public int Entity{i-1}Id {{ get; set; }}\n    public Entity{i-1} Parent {{ get; set; }}" if i else ""
        open(os.path.join(out, f"src/App/Entities/Entity{i}.cs"), "w").write(
            f"namespace App.Entities;\npublic class Entity{i}\n{{\n    public int Id {{ get; set; }}\n    {parent}\n    {child}\n}}\n")
        sets.append(f"    public DbSet<Entity{i}> Entity{i}s {{ get; set; }}")
    open(os.path.join(out, "src/App/AppDb.cs"), "w").write("using Microsoft.EntityFrameworkCore;\nnamespace App;\npublic class AppDb : DbContext\n{\n"
                                                           + "\n".join(sets) + "\n    // config\n}\n")
    open(os.path.join(out, "src/App/Program.cs"), "w").write('var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/health", () => "ok");\napp.Run();\n')
    for j in range(m):
        body = "\n".join(f"    public int Compute{k}(int x)\n    {{\n        // helper {k}\n        return x * {k} + {j};\n    }}" for k in range(10))
        open(os.path.join(out, f"src/App/Services/Service{j}.cs"), "w").write(f"namespace App.Services;\npublic class Service{j}\n{{\n{body}\n}}\n")


def test_csharp_9_cascade_delete_reads_each_file_once(tmp_path):
    import code2design.detectors.csharp as cs
    out = str(tmp_path / "perf")
    _gen_perf(out, 80, 200)
    n, orig = [0], cs._strip_comments

    def counted(t):
        n[0] += 1
        return orig(t)
    cs._strip_comments = counted
    try:
        t = time.time()
        facts = analyze(out)[1]
        took = time.time() - t
    finally:
        cs._strip_comments = orig
    files = 80 + 200 + 2
    assert n[0] <= 4 * files, n[0]          # was once per file per relationship (80 x 282)
    assert took < 60
    assert sum(1 for f in facts.by_kind("store_relation") if f["load"] == "cascade_delete") == 79


def test_csharp_10_projection_query_is_no_table():
    assert stores("csharp-10") == ["Order", "OrderLine"]
    r = routes("csharp-10")
    assert r["GET /orders/dto"]["reach"] == ["Order"]
    assert r["GET /orders/names"]["reach"] == ["Order"]


def test_csharp_11_materialised_list_add_is_no_write():
    acc = accesses("csharp-11")
    assert not [a for a in acc if a[0] == "OrdersController.cs" and a[2] == "write"]


def test_csharp_12_non_generic_identity_context_without_roles_is_user_only():
    for fx in ("csharp-12", "csharp-12b"):
        r = routes(fx)
        assert r["POST /account/login"]["reach"] == ["AspNetUsers"], fx
        assert stores(fx) == ["AspNetUsers"], fx


def test_csharp_13_identity_renames_for_custom_types_and_configurations():
    assert stores("csharp-13") == ["Roles", "UserRoles", "Users"]


def test_csharp_14_identity_user_type_is_the_users_table():
    r = routes("csharp-14")
    assert r["GET /orders/with-user"]["reach"] == ["AspNetUsers", "Order"]
    assert r["GET /orders/by-user"]["reach"] == ["AspNetUsers", "Order"]
    r13 = routes("csharp-13")
    assert r13["GET /users"]["reach"] == ["Users"]


def test_csharp_15_each_service_keeps_its_convention_prefix():
    r = routes("csharp-15")
    assert set(r) == {"GET /catalog-api/items", "GET /ordering-api/items"}


def test_csharp_16_combine_only_convention_leaves_unrouted_controllers():
    r = routes("csharp-16")
    assert set(r) == {"GET /api/orders", "GET /ping"}


def test_csharp_17_map_identity_api_on_inline_group():
    r = routes("csharp-17")
    for route in ("POST /account/register", "POST /account/login", "POST /account/refresh", "GET /account/confirmEmail",
                  "POST /account/forgotPassword", "POST /account/resetPassword", "POST /account/manage/2fa",
                  "GET /account/manage/info", "POST /account/manage/info"):
        assert route in r, route
    assert r["GET /account/manage/info"]["controls"]
    assert r["POST /account/login"]["controls"] == []


def test_csharp_18_query_extension_through_locals_and_chains():
    r = routes("csharp-18")
    assert r["GET /orders/detailed"]["reach"] == ["Order", "OrderLine"]
    r = routes("csharp-18b")
    assert r["GET /baskets/open"]["reach"] == ["Basket", "BasketItem"]


def test_csharp_19_in_memory_collection_lambda_is_no_query():
    r = routes("csharp-19")
    assert r["POST /orders/cart-summary"]["reach"] == []


def test_csharp_20_project_to_count_flattening_reads_collection():
    r = routes("csharp-20")
    assert "OrderLine" in r["GET /orders/dto"]["reach"]


def test_csharp_21_else_branch_with_nested_braces_and_whole_member_tests():
    for v in ("else-flat", "else-nested"):
        r = routes("csharp-21/" + v)
        for route, info in r.items():
            if route != "GET /api/orders":
                assert info["cond"] is True, (v, route)
    for fx in ("csharp-21/ident", "csharp-21b"):
        r = routes(fx)
        assert not any(info["cond"] for info in r.values()), fx


def test_csharp_22_generate_token_is_no_write():
    acc = accesses("csharp-22")
    assert ("AccountController.cs", 27, "read", "AspNetUsers", "GeneratePasswordResetTokenAsync") in acc
    assert not [a for a in acc if a[4] == "GeneratePasswordResetTokenAsync" and a[2] == "write"]


def test_csharp_1_order_decided_only_within_one_method_body():
    # UseStaticFiles in a helper method that Configure calls after UseAuthorization: text order is not
    # pipeline order, so the fallback policy stays
    r = routes("csharp-1-helper")
    assert r["GET *"]["controls"] == ["authorization fallback policy"]
    r = routes("csharp-1-after")
    assert r["GET *"]["controls"] == ["authorization fallback policy"]
    assert r["GET /swagger/{documentName}/swagger.json"]["controls"] == ["authorization fallback policy"]


def test_csharp_2_fallback_policy_set_to_null_is_no_control():
    for fx in ("csharp-2-null-c", "csharp-2-null-d"):
        assert routes(fx)["GET /api/orders"]["controls"] == [], fx


def test_csharp_21_braceless_if_else_chain():
    assert routes("csharp-21-braceless")["GET /swagger/{documentName}/swagger.json"]["cond"] is True
    r = routes("csharp-21-braceless-chain")
    assert r["GET /swagger/{documentName}/swagger.json"]["cond"] is True     # brace-less else-if chain on the environment
    assert not r["GET /swagger"]["cond"]                                    # else of a non-environment test
