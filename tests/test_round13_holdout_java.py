"""Round 13, second hold-out (spring-petclinic-rest): Spring mechanisms replayed on minimal fixtures
(tests/fixtures13/holdout2), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": ([ctl[c]["kind"] for c in e["controls"]], sorted(names[x] for x in e["reaches"]))
            for e in ir["entry_points"]}, facts


def test_openapi_generator_interface_only_routes_are_served_by_the_implementing_controller():
    """openapi-generator-maven-plugin (spring, interfaceOnly, useTags): the PetsApi interface is generated at build
    time; the @RestController implementing it serves its operations under its own @RequestMapping."""
    r, _f = routes("oag-interface-only")
    assert r["GET /api/pets"][1] == ["SQL database: pets"]
    assert "GET /api/pets/{petId}" in r
    assert not [k for k in r if "oops" in k]          # OopsApi has no implementation: no route


def test_openapi_generator_client_library_is_not_a_server():
    r, _f = routes("oag-client-library")
    assert not [k for k in r if k.startswith("GET /api/pets") or "/pets" in k]


def test_active_profile_properties_enable_the_h2_console():
    assert "ANY /h2-console/*" in routes("profile-h2")[0]


def test_inactive_profile_properties_are_ignored():
    assert not [k for k in routes("profile-h2-inactive")[0] if "h2-console" in k]


def test_conditional_on_property_false_disables_the_filter_chain_and_method_security():
    r, _f = routes("cond-security")
    assert r["GET /greeting"][0] == []
    assert r["GET /admin"][0] == []                   # @EnableMethodSecurity sits only on the inactive configuration


def test_conditional_on_property_true_keeps_the_filter_chain_and_method_security():
    r, _f = routes("cond-security-on")
    assert r["GET /greeting"][0] == ["authn"]
    assert sorted(r["GET /admin"][0]) == ["authn", "authz"]


def test_entity_manager_expression_argument_and_native_sql_resolve_tables():
    r, facts = routes("em-table")
    assert r["DELETE /pets/{id}"][1] == ["SQL database: pet_tags", "SQL database: pets"]
    acc = [a for a in facts.by_kind("store_access") if a.get("method") in ("remove", "createNativeQuery")]
    assert all(a.get("logical_name") for a in acc)
    assert {(a["method"], a["operation"], a["logical_name"]) for a in acc} >= {("remove", "write", "pets"), ("createNativeQuery", "write", "pet_tags")}


def test_entity_manager_expression_of_non_entities_stays_an_unresolved_write():
    """No entity type and no nested EntityManager call: the write is kept, to an unresolved table."""
    r, facts = routes("em-table-nonentity")
    acc = [a for a in facts.by_kind("store_access") if a.get("method") in ("remove", "createNativeQuery")]
    assert [(a["operation"], a["logical_name"]) for a in acc if a["method"] == "remove"] == [("write", None)]
    assert [(a["operation"], a["logical_name"]) for a in acc if a["method"] == "createNativeQuery"] == [("read", "pet_tags")]


def test_entity_manager_new_and_cast_arguments_resolve_the_entity():
    """em.persist(new Pet(..)) and em.merge((Pet) x): the constructed / cast class is the entity."""
    r, facts = routes("em-persist-new")
    assert r["DELETE /pets/{id}"][1] == ["SQL database: pets"]
    r, facts = routes("em-new-cast")
    got = {(a["method"], a["logical_name"]) for a in facts.by_kind("store_access") if a.get("method") in ("persist", "merge")}
    assert got == {("persist", "pets"), ("merge", "pets")}


def test_entity_manager_nested_write_of_unknown_entity_is_reported_once():
    """em.remove(em.contains(x) ? x : em.merge(x)) with x untyped: only the nested merge reports the unresolved write."""
    r, facts = routes("em-nested-unknown")
    acc = [(a["method"], a["logical_name"]) for a in facts.by_kind("store_access") if a.get("method") in ("remove", "merge")]
    assert acc == [("merge", None)]


def test_spring_data_repository_behind_a_domain_interface_and_inactive_profiles():
    """SpringDataPetRepository extends PetRepository, Repository<Pet, Integer>: the proxy behind PetRepository under
    the active profile, with Pet's EAGER visits; the @Profile("jdbc") implementation is not a bean."""
    r, _f = routes("sd-domain-profiles")
    assert r["GET /pets"][1] == ["SQL database: pets", "SQL database: visits"]


def test_the_other_profile_keeps_the_jdbc_implementation():
    r, _f = routes("sd-domain-profiles-jdbc")
    assert r["GET /pets"][1] == ["SQL database: legacy_pets"]


def test_spring_data_custom_implementation_fragment_runs_for_its_method():
    """<Repository>Impl / <Fragment>Impl: Spring Data calls the custom implementation of a fragment method."""
    r, _f = routes("sd-fragment")
    assert "SQL database: pet_tags" in r["DELETE /pets"][1]
    assert "SQL database: pet_tags" not in r["GET /pets"][1]


def test_openapi_generator_gradle_plugin_without_tags_groups_by_first_path_segment():
    r, _f = routes("oag-gradle")
    assert {"GET /api/pets", "GET /api/pets/{petId}"} <= set(r)
    assert not [k for k in r if "oops" in k]


def test_openapi_generator_gradle_root_dir_is_the_root_project():
    """inputSpec "$rootDir/specs/api.yml" in app/build.gradle.kts names the root project's specs/ directory."""
    r, _f = routes("oag-rootdir")
    assert r["GET /api/pets"][1] == ["SQL database: pets"]


def test_openapi_generator_root_dir_does_not_resolve_inside_the_module():
    assert not [k for k in routes("oag-rootdir-module")[0] if "/pets" in k]


def test_openapi_generator_names_operations_like_the_generator():
    """No operationId: path parts then the HTTP method (GET /pets -> petsGet); operationId "create-pet" -> createPet."""
    r, _f = routes("oag-no-operationid")
    assert r["GET /v1/pets"] == (["authz"], ["SQL database: pets"])
    assert r["POST /v1/pets"][1] == ["SQL database: pets"]


def test_openapi_generator_verb_first_or_raw_names_are_not_the_handlers():
    r, _f = routes("oag-no-operationid-misnamed")
    assert r["GET /v1/pets"] == ([], [])
    assert r["POST /v1/pets"] == ([], [])


def test_operation_id_naming():
    from code2design.detectors.java import _oag_operation_id
    assert _oag_operation_id(None, "get", "/pets/{petId}") == "petsPetIdGet"
    assert _oag_operation_id(None, "get", "/") == "rootGet"
    assert _oag_operation_id("list-owners", "get", "/owners") == "listOwners"
    assert _oag_operation_id("ListOwners", "get", "/owners") == "listOwners"
    assert _oag_operation_id("return", "get", "/x") == "callReturn"


def test_profile_gated_yaml_document_does_not_apply_under_another_profile():
    """A `---` document with spring.config.activate.on-profile: prod applies only when prod is active."""
    assert not [k for k in routes("profile-multidoc")[0] if "h2-console" in k]


def test_profile_gated_yaml_document_applies_under_its_profile():
    assert "ANY /h2-console/*" in routes("profile-multidoc-active")[0]
