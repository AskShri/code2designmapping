"""Round 12: the design delta names the threat-model questions a change raises."""
import os
import shutil
from code2design.pipeline import analyze
from code2design.diff import markdown, questions

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "orders-service", "app")

HOOKS = '''import { Router } from "express";
import axios from "axios";
import { pool } from "../infra/db";

export const hooksRouter = Router();

hooksRouter.post("/shipping", async (req, res) => {
  await pool.query("UPDATE orders SET shipping_address = $1 WHERE id = $2", [req.body.address, req.body.orderId]);
  await pool.query("INSERT INTO shipments (order_id, carrier) VALUES ($1, $2)", [req.body.orderId, req.body.carrier]);
  await axios.post("http://api.shipfast.example/v1/track", { email: req.body.customerEmail });
  res.status(204).end();
});
'''


def _pair(tmp_path):
    base, head = str(tmp_path / "base"), str(tmp_path / "head")
    shutil.copytree(APP, base)
    shutil.copytree(APP, head)
    p = os.path.join(head, "src", "index.ts")
    s = open(p).read()
    assert "app.use(requireJwt());" in s
    open(p, "w").write(s.replace("app.use(requireJwt());", 'import { hooksRouter } from "./hooks/routes";\napp.use("/webhooks", hooksRouter);\napp.use(requireJwt());'))
    os.makedirs(os.path.join(head, "src", "hooks"))
    open(os.path.join(head, "src", "hooks", "routes.ts"), "w").write(HOOKS)
    with open(os.path.join(head, "src", "orders", "routes.ts"), "a") as fh:
        fh.write('\nordersRouter.delete("/:id", async (req, res) => {\n  await getOrder(req.params.id);\n  res.status(204).end();\n});\n')
    return analyze(base, name="orders")[3], analyze(head, name="orders")[3]


def test_questions_name_each_change_and_its_line(tmp_path):
    base, head = _pair(tmp_path)
    q = questions(base, head)
    text = "\n".join(q)
    # a new unauthenticated webhook: who is the sender
    assert q[0].startswith("1. [attack surface] New entry point `POST /webhooks/shipping` can be called without authentication (src/hooks/routes.ts:7)")
    assert "No signature check was found" in q[0]
    # a new external system, with what it receives and how
    assert "New external system **api.shipfast.example** (src/hooks/routes.ts:10). It receives pii data. Encryption in transit: none." in text
    # data crossing a trust boundary inside the deployment: one question per set of boundaries, not one per flow
    assert text.count("across a trust boundary") == 1 and "handler to Postgres: orders; POST /webhooks/shipping handler to Postgres: shipments" in text
    # a login without an authorization check, a new store, a new weakness, missing validation
    assert "[controls] New entry point `DELETE /orders/{id}` requires a login but no authorization check was found" in text
    assert "[assets] New data store **Postgres: shipments**" in text
    assert "[controls] New weakness: plain http:// to api.shipfast.example" in text
    assert "No input validation was found on `POST /webhooks/shipping`." in text
    # the most pressing first: unauthenticated entry before the rest
    assert [x.split("]")[0].split("[")[1] for x in q[:2]] == ["attack surface", "attack surface"]
    assert "### Questions for the threat model" in markdown(base, head)


def test_no_change_asks_nothing_and_the_order_is_stable(tmp_path):
    base, head = _pair(tmp_path)
    assert questions(head, head) == [] and "Questions for the threat model" not in markdown(head, head)
    assert questions(base, head) == questions(base, head)
    # removing the login from a route asks what protects it now
    stripped = {**head, "entry_points": [dict(e, controls=[c for c in e["controls"] if not c.startswith("ctl:") or
                                                          next(x for x in head["controls"] if x["id"] == c)["kind"] != "authn"]) for e in head["entry_points"]]}
    lost = "\n".join(questions(head, stripped))
    assert "no longer has" in lost and "(authn)" in lost and "What protects it now?" in lost
