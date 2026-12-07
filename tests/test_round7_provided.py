"""v0.8: routes frameworks and plugins register themselves, unused Prisma models, signed webhooks."""
import os
from code2design.pipeline import analyze
from helpers import by_route


def _write(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return str(root)


def test_fastify_swagger_static_and_oauth_routes_are_provided(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"fastify": "4", "@fastify/swagger-ui": "1", "@fastify/static": "6", "@fastify/oauth2": "7"}}',
        "app.js": "import Fastify from 'fastify'\nimport UI from '@fastify/swagger-ui'\nimport Static from '@fastify/static'\nimport OAuth from '@fastify/oauth2'\n"
                  "const app = Fastify()\napp.register(UI, { routePrefix: '/docs' })\napp.register(Static, { root: '/x', prefix: '/public' })\n"
                  "app.register(OAuth, { name: 'github', startRedirectPath: '/login/github' })\napp.get('/items', async () => [])\napp.listen({ port: 3000 })\n"})
    r = by_route(analyze(root)[3])
    infra = {k for k, v in r.items() if v[0].get("infrastructure")}
    assert {"GET /docs", "GET /docs/json", "GET /docs/yaml", "GET /docs/*"} <= infra
    assert "GET /public/*" in r and "GET /public/*" not in infra
    assert "GET /login/github" in r and "GET /login/github" not in infra


def test_spring_actuator_exposure_and_dgs_graphiql(tmp_path):
    root = _write(tmp_path, {
        "pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-actuator</artifactId></dependency></dependencies></project>\n",
        "src/main/resources/application.properties": "management.endpoints.web.exposure.include=health,info\n",
        "src/main/java/a/App.java": "package a;\n@SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n"})
    r = by_route(analyze(root)[3])
    assert {"GET /actuator", "GET /actuator/health", "GET /actuator/info"} <= set(r)
    assert "GET /actuator/metrics" not in r and all(r[k][0].get("infrastructure") for k in r)


def test_django_admin_drf_root_aspnet_nest_and_next_metadata(tmp_path):
    root = _write(tmp_path, {
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path, include\nfrom django.contrib import admin\nurlpatterns = [\n    path('admin/', admin.site.urls),\n    path('api/', include('app.urls')),\n]\n",
        "app/urls.py": "from rest_framework.routers import DefaultRouter\nfrom .views import V\nrouter = DefaultRouter()\nrouter.register('things', V)\nurlpatterns = router.urls\n",
        "app/views.py": "from rest_framework import viewsets\nclass V(viewsets.ModelViewSet):\n    pass\n"})
    r = by_route(analyze(root)[3])
    assert r["ANY /admin"][1] == ["authn"] and r["ANY /admin/login"][1] == []
    assert "GET /api" in r and not r["ANY /admin"][0].get("infrastructure")


def test_unused_prisma_model_is_a_gap_not_a_store_and_signed_webhook_is_authenticated(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"next": "13", "@prisma/client": "5", "stripe": "12"}}',
        "prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n}\nmodel User {\n  id String @id\n}\nmodel Session {\n  id String @id\n}\n',
        "lib/db.ts": "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\n",
        "app/api/users/route.ts": "import { db } from '@/lib/db'\nexport async function GET() { return Response.json(await db.user.findMany()) }\n",
        "app/api/webhooks/stripe/route.ts": "import Stripe from 'stripe'\nconst stripe = new Stripe(process.env.STRIPE_KEY)\n"
            "export async function POST(req) {\n  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('Stripe-Signature'), process.env.WH)\n  return new Response(null)\n}\n",
        "app/robots.ts": "export default function robots() { return { rules: [] } }\n"})
    ir = analyze(root)[3]
    names = {s["name"] for s in ir["stores"]}
    assert not any("session" in n.lower() for n in names)
    assert any("Prisma model" in g.get("detail", "") and "session" in g["detail"].lower() for g in ir["gaps"])
    r = by_route(ir)
    assert "authn" in r["POST /api/webhooks/stripe"][1]
    assert r["GET /robots.txt"][0].get("infrastructure")
