"""Reachability fixtures (Phase 2, WP-2.2): REA-01..12 from the starter kit, REA-13..19 for the seven
false negatives, and extras for the diff-symbol mapper and the request checks.

Each fixture is a small project in memory. The question is always the same: can an entry point reach
a use of a vulnerable symbol? A wrong "reachable" costs minutes; a wrong "not_reachable" hides a risk,
so the expectations below err toward reporting.
"""

import textwrap

import pytest

from spectra_analysis.reach import enclosing_symbols
from spectra_analysis.reach.project import ENGINE_VERSION, Project
from spectra_analysis.reach.service import (
    MAX_FILES,
    RequestError,
    assess,
    check_files,
    check_queries,
    safe_path,
)

VULN = {"yaml.load", "yaml.full_load"}


def project(files: dict[str, str]) -> Project:
    return Project.from_files({name: textwrap.dedent(body) for name, body in files.items()})


# --------------------------------------------------------------------- REA-01..12 (starter kit)

def test_rea01_direct_call_from_route():
    p = project({"app/__init__.py": "", "app/views.py": """
        import yaml
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/import", methods=["POST"])
        def import_config():
            return yaml.load(request.data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["app.views.import_config", "yaml.load"]


def test_rea02_transitive_call_through_three_modules():
    p = project({
        "app/__init__.py": "",
        "app/views.py": """
            from flask import Flask
            from app.services import import_settings
            app = Flask(__name__)

            @app.post("/settings")
            def upload():
                return import_settings("x")
        """,
        "app/services.py": """
            from .parsing import parse
            def import_settings(raw):
                return parse(raw)
        """,
        "app/parsing.py": """
            import yaml
            def parse(raw):
                return yaml.full_load(raw)
        """,
    })
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["app.views.upload", "app.services.import_settings", "app.parsing.parse", "yaml.full_load"]


def test_rea03_aliased_import():
    p = project({"svc.py": """
        from yaml import load as parse_yaml
        from fastapi import FastAPI
        api = FastAPI()

        @api.get("/cfg")
        def cfg(body: str):
            return parse_yaml(body)
    """})
    assert p.reachability(VULN).status == "reachable"


def test_rea04_unused_import_is_not_reachable():
    p = project({"svc.py": """
        import yaml
        from fastapi import FastAPI
        api = FastAPI()

        @api.get("/ping")
        def ping():
            return "pong"
    """})
    assert p.reachability(VULN).status == "not_reachable"


def test_rea05_used_only_in_tests_is_not_reachable():
    p = project({
        "svc.py": """
            from fastapi import FastAPI
            api = FastAPI()

            @api.get("/ping")
            def ping():
                return "pong"
        """,
        "tests/test_fixtures.py": """
            import yaml
            def test_load():
                assert yaml.load("a: 1")
        """,
    })
    assert p.reachability(VULN).status == "not_reachable"


def test_rea06_dead_code_is_not_reachable():
    p = project({"svc.py": """
        import yaml
        from fastapi import FastAPI
        api = FastAPI()

        def legacy_import(raw):          # never called
            return yaml.load(raw)

        @api.get("/ping")
        def ping():
            return "pong"
    """})
    assert p.reachability(VULN).status == "not_reachable"


def test_rea07_dynamic_dispatch_is_unknown_not_safe():
    p = project({"svc.py": """
        import yaml
        from fastapi import FastAPI
        api = FastAPI()

        @api.get("/parse")
        def parse(fmt: str, body: str):
            loader = getattr(yaml, fmt)
            return loader(body)
    """})
    assert p.reachability(VULN).status == "unknown"


def test_rea08_class_based_view_through_self():
    p = project({"views.py": """
        import yaml
        from flask.views import MethodView

        class ImportView(MethodView):
            def post(self):
                return self._parse("x")

            def _parse(self, raw):
                return yaml.load(raw)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["views.ImportView.post", "views.ImportView._parse", "yaml.load"]


def test_rea09_cli_main_block_is_an_entry_point():
    p = project({"tool.py": """
        import sys
        import yaml

        def main(path):
            return yaml.load(open(path))

        if __name__ == "__main__":
            main(sys.argv[1])
    """})
    assert p.reachability(VULN).status == "reachable"


def test_rea10_import_time_use_is_reachable():
    p = project({"settings.py": """
        import yaml
        CONFIG = yaml.load(open("config.yml"))
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["settings.<module>", "yaml.load"]


def test_rea11_instance_method_call_is_followed_conservatively():
    p = project({
        "service.py": """
            import yaml
            class Importer:
                def run(self, raw):
                    return yaml.load(raw)
        """,
        "api.py": """
            from fastapi import FastAPI
            from service import Importer
            api = FastAPI()

            @api.post("/import")
            def do_import(body: str):
                worker = Importer()
                return worker.run(body)
        """,
    })
    r = p.reachability(VULN)
    assert r.status == "reachable" and r.approximate
    assert r.path[-2:] == ["service.Importer.run", "yaml.load"]


def test_rea12_nested_function_counts_as_parent():
    p = project({"svc.py": """
        import yaml
        from fastapi import FastAPI
        api = FastAPI()

        @api.post("/batch")
        def batch(items: list[str]):
            def one(raw):
                return yaml.load(raw)
            return [one(i) for i in items]
    """})
    assert p.reachability(VULN).status == "reachable"


# ------------------------------------------------------------ REA-13..19 (the false negatives)

def test_rea13_src_layout_names_modules_from_src():
    p = project({
        "src/app/__init__.py": "",
        "src/app/views.py": """
            import yaml
            from flask import Flask, request
            app = Flask(__name__)

            @app.route("/import", methods=["POST"])
            def import_config():
                return yaml.load(request.data)
        """,
    })
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["app.views.import_config", "yaml.load"]


def test_rea14_function_local_import_binds_only_in_that_function():
    reached = project({"svc.py": """
        from flask import Flask
        app = Flask(__name__)

        def parse(raw):
            import yaml
            return yaml.load(raw)

        @app.route("/x", methods=["POST"])
        def x(raw):
            return parse(raw)
    """})
    r = reached.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["svc.x", "svc.parse", "yaml.load"]

    # yaml is imported inside loads_locally only; leaked() uses the bare name and has no import of its own.
    leaked = project({"svc.py": """
        from flask import Flask
        app = Flask(__name__)

        def loads_locally():
            import yaml
            return yaml.safe_load("a")

        def leaked(raw):
            return yaml.load(raw)

        @app.route("/x", methods=["POST"])
        def x(raw):
            return leaked(raw)
    """})
    assert leaked.reachability(VULN).status == "not_reachable"


def test_rea15_star_import_binds_bare_names_to_the_external_module():
    p = project({"views.py": """
        from yaml import *
        from flask import Flask
        app = Flask(__name__)

        @app.route("/x", methods=["POST"])
        def x(data):
            return load(data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["views.x", "yaml.load"]


def test_rea16_init_reexport_is_followed_to_the_definition():
    p = project({
        "app/__init__.py": "from app.parsing import parse\n",
        "app/parsing.py": "import yaml\n\ndef parse(raw):\n    return yaml.load(raw)\n",
        "app/views.py": """
            from flask import Flask
            from app import parse
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def upload(data):
                return parse(data)
        """,
    })
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["app.views.upload", "app.parsing.parse", "yaml.load"]


def test_rea17_local_aliases_resolve_to_the_target():
    p = project({"svc.py": """
        import yaml
        from flask import Flask
        app = Flask(__name__)

        @app.route("/module-alias", methods=["POST"])
        def by_module(data):
            lib = yaml
            return lib.load(data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["svc.by_module", "yaml.load"]

    p = project({"svc.py": """
        import yaml
        from flask import Flask
        app = Flask(__name__)

        @app.route("/function-alias", methods=["POST"])
        def by_function(data):
            fn = yaml.load
            return fn(data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["svc.by_function", "yaml.load"]


def test_rea18_literal_dynamic_import_binds_the_module():
    p = project({"svc.py": """
        import importlib
        from flask import Flask
        app = Flask(__name__)

        @app.route("/x", methods=["POST"])
        def x(data):
            return importlib.import_module("yaml").load(data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["svc.x", "yaml.load"]


def test_rea18_non_literal_dynamic_import_is_unknown_when_the_project_uses_the_package():
    p = project({
        "svc.py": """
            import importlib
            from flask import Flask
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(name, data):
                return importlib.import_module(name).load(data)
        """,
        "other.py": "import yaml\n",
    })
    assert p.reachability(VULN).status == "unknown"


def test_rea19_chained_factory_call_is_unknown_not_safe():
    loaders = """
        import yaml
        REGISTRY = {}

        def make_loader(kind):
            return REGISTRY[kind]
    """
    p = project({
        "loaders.py": loaders,
        "svc.py": """
            from flask import Flask
            from loaders import make_loader
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(data):
                return make_loader("yaml")(data)
        """,
    })
    assert p.reachability(VULN).status == "unknown"

    p = project({
        "loaders.py": loaders,
        "svc.py": """
            from flask import Flask
            from loaders import make_loader
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(data):
                handler = make_loader("yaml")
                return handler(data)
        """,
    })
    assert p.reachability(VULN).status == "unknown"


def test_rea19_opaque_call_without_the_package_in_the_project_is_not_reachable():
    p = project({
        "loaders.py": "REGISTRY = {}\n\ndef make_loader(kind):\n    return REGISTRY[kind]\n",
        "svc.py": """
            from flask import Flask
            from loaders import make_loader
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(data):
                return make_loader("json")(data)
        """,
    })
    assert p.reachability(VULN).status == "not_reachable"


# ------------------------------------------------------------------------------ extras

def test_class_body_code_runs_at_import():
    p = project({"cfg.py": """
        import yaml

        class Config:
            LOADED = yaml.load("a: 1")
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["cfg.<module>", "yaml.load"]


def test_each_hop_names_its_file_and_line_and_a_library_symbol_names_neither():
    body = """
        import yaml
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/import", methods=["POST"])
        def import_config():
            return yaml.load(request.data)
    """
    p = project({"app/views.py": body})
    r = p.reachability(VULN)
    expected_line = textwrap.dedent(body).splitlines().index("def import_config():") + 1
    assert r.locations == [
        {"qualname": "app.views.import_config", "path": "app/views.py", "line": expected_line},
        {"qualname": "yaml.load", "path": None, "line": None},
    ]
    assert r.to_dict()["locations"] == r.locations


def test_engine_version_is_reported():
    assert ENGINE_VERSION == "reach-1.1.0"


def test_assess_answers_each_query_from_one_index():
    result = assess(
        {"svc.py": "import yaml\nfrom flask import Flask\napp = Flask(__name__)\n"
                   "@app.route('/x', methods=['POST'])\ndef x(d):\n    return yaml.load(d)\n"},
        [("hit", {"yaml.load"}), ("miss", {"json.loads"})],
    )
    assert result["engine"] == ENGINE_VERSION
    assert [r["id"] for r in result["results"]] == ["hit", "miss"]
    assert result["results"][0]["status"] == "reachable"
    assert result["results"][1]["status"] == "not_reachable"


def test_enclosing_symbols_names_the_innermost_def():
    source = textwrap.dedent('''\
        import os

        class Loader:
            def load(self, raw):
                return raw

        def outer():
            def inner():
                return 1
            return inner
    ''').encode()
    out = enclosing_symbols(source, [1, 4, 5, 9, 10])
    assert out == [
        {"line": 1, "qualname": None},
        {"line": 4, "qualname": "Loader.load"},
        {"line": 5, "qualname": "Loader.load"},
        {"line": 9, "qualname": "outer.inner"},
        {"line": 10, "qualname": "outer"},
    ]


def test_enclosing_symbols_ignores_comments_and_docstrings():
    source = textwrap.dedent('''\
        def load(raw):
            """Parse raw.

            Not the code under review.
            """
            # a comment
            return raw
    ''').encode()
    # lines: 1 def, 2-5 docstring, 6 comment, 7 return
    out = enclosing_symbols(source, [2, 3, 5, 6, 7])
    assert [r["qualname"] for r in out] == [None, None, None, None, "load"]


def test_safe_path_refuses_escapes():
    for bad in ["../x.py", "a/../b.py", "/etc/x.py", "C:/x.py", "a\\b.py", "a//b.py", "a/./b.py", "x.txt", ""]:
        with pytest.raises(RequestError):
            safe_path(bad)
    assert safe_path("src/app/views.py") == "src/app/views.py"


def test_check_queries_rejects_symbols_that_are_not_dotted_names():
    with pytest.raises(RequestError):
        check_queries([("q", ["yaml.load; rm -rf"])])
    with pytest.raises(RequestError):
        check_queries([("q", [])])
    assert check_queries([("q", ["yaml.load"])]) == [("q", {"yaml.load"})]


def test_check_files_limits_the_count():
    with pytest.raises(RequestError) as info:
        check_files([(f"m{i}.py", "") for i in range(MAX_FILES + 1)])
    assert info.value.status == 413


# ------------------------------------------------------------ REA-21..24 (code review regressions)

def test_rea21_chained_factory_method_and_factory_instance_are_unknown():
    loaders = """
        import yaml
        def make_loader(kind):
            return yaml
    """
    p_chain = project({
        "loaders.py": loaders,
        "svc.py": """
            from flask import Flask
            from loaders import make_loader
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(data):
                return make_loader("yaml").load(data)
        """,
    })
    assert p_chain.reachability(VULN).status == "unknown"

    p_inst = project({
        "loaders.py": loaders,
        "svc.py": """
            from flask import Flask
            from loaders import make_loader
            app = Flask(__name__)

            @app.route("/x", methods=["POST"])
            def x(data):
                cleaner = make_loader("yaml")
                return cleaner.load(data)
        """,
    })
    assert p_inst.reachability(VULN).status == "unknown"


def test_rea22_nested_function_local_import_binds_within_inner_scope():
    p = project({"svc.py": """
        from flask import Flask
        app = Flask(__name__)

        @app.post("/nested")
        def outer(data):
            def inner(raw):
                import yaml as y
                return y.load(raw)
            return inner(data)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.path == ["svc.outer", "yaml.load"]

    isolated = project({"svc.py": """
        from flask import Flask
        app = Flask(__name__)

        @app.post("/nested")
        def outer(data):
            def inner():
                import yaml as y
                return y.safe_load("a: 1")
            def other(raw):
                return y.load(raw)
            return other(data)
    """})
    assert isolated.reachability(VULN).status == "not_reachable"


def test_rea23_base_class_stub_followed_to_subclass_override():
    p = project({"views.py": """
        import yaml
        from flask.views import MethodView

        class BaseView(MethodView):
            def post(self):
                return self._parse("x")
            def _parse(self, raw):
                raise NotImplementedError

        class SubView(BaseView):
            def _parse(self, raw):
                return yaml.load(raw)
    """})
    r = p.reachability(VULN)
    assert r.status == "reachable"
    assert r.approximate is True
    assert r.path == ["views.BaseView.post", "views.SubView._parse", "yaml.load"]


def test_rea24_aliased_dynamic_import_reassignment_and_decorated_diff_symbols():
    p_dyn = project({"svc.py": """
        from importlib import import_module as im
        from flask import Flask
        app = Flask(__name__)

        @app.post("/dyn")
        def dyn(data):
            return im("yaml").load(data)
    """})
    assert p_dyn.reachability(VULN).status == "reachable"

    p_reassign = project({"svc.py": """
        import yaml
        from flask import Flask
        app = Flask(__name__)

        def make_noop():
            return object()

        @app.post("/re")
        def re(data):
            x = make_noop()
            x = yaml
            return x.load(data)
    """})
    assert p_reassign.reachability(VULN).status == "reachable"

    source = textwrap.dedent('''\
        @app.route("/x")
        def decorated(raw):
            return raw
    ''').encode()
    assert enclosing_symbols(source, [1, 2, 3]) == [
        {"line": 1, "qualname": "decorated"},
        {"line": 2, "qualname": "decorated"},
        {"line": 3, "qualname": "decorated"},
    ]

