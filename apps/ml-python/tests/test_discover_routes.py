"""WP-3.1 discover.py Nest + Django coverage."""
from spectra_analysis.routes.discover import discover_routes


def test_nestjs_controller_prefix():
    routes = discover_routes(
        {
            "users.controller.ts": """
@Controller('users')
export class UsersController {
  @Get(':id')
  getOne() {}
  @Post()
  create() {}
}
"""
        }
    )
    assert any(r["method"] == "GET" and "users" in r["path"] and r["framework"] == "nestjs" for r in routes)
    assert any(r["method"] == "POST" and "users" in r["path"] for r in routes)


def test_django_urlpatterns():
    routes = discover_routes(
        {
            "urls.py": """
from django.urls import path
urlpatterns = [
    path('accounts/login/', views.login),
    path('api/items/', views.items),
]
"""
        }
    )
    assert any(r["path"] == "/accounts/login" and r["framework"] == "django" for r in routes)
    assert any(r["path"] == "/api/items" for r in routes)


def test_express_still_works():
    routes = discover_routes({"app.js": "app.get('/health', h);\n"})
    assert any(r["method"] == "GET" and r["path"] == "/health" for r in routes)
