"""Reachability benchmark cases (Phase 2, WP-2.2, T-P2-REA-20).

Each case is a small Python project as the scanner sees it (a dict of relative path to source), the
vulnerable symbols of one finding, and the label: is a call to one of those symbols reachable from an
entry point (a web route or a task)?

Labels: `reachable`, `not_reachable` or `unknown` (dynamic code could hide a path).

Status of these labels: drafted by the engineering team from the patterns below, one labeller. The
dual-reviewer labels on real PyPI projects are a human deliverable (see the plan's Human-Owned Exit
Deliverables) and are not claimed here. Do not change a label to match the engine: a disagreement is
either an engine bug or a wrong label, and both are read by a person.

The package is pyyaml throughout, with symbol `yaml.load` (affected below 5.4 without a Loader).
"""

from __future__ import annotations

SYMBOLS = ["yaml.load"]


def _route(name: str, body: str, url: str = "/x") -> str:
    return (
        "from flask import Flask, request\n"
        "import yaml\n"
        "app = Flask(__name__)\n\n"
        f'@app.route("{url}", methods=["POST"])\n'
        f"def {name}():\n"
        f"{body}\n"
    )


def _direct(i: int) -> dict:
    names = ["import_config", "load_settings", "parse_body", "read_payload", "ingest", "decode", "upload_doc", "restore", "sync", "accept", "merge", "apply"]
    name = names[i % len(names)]
    return {
        "app.py": _route(name, "    return yaml.load(request.data)", url=f"/{name}"),
    }


def _chain(depth: int) -> dict:
    lines = ["import yaml", "from flask import Flask, request", "app = Flask(__name__)", ""]
    lines += ["def level0(data):", "    return yaml.load(data)", ""]
    for d in range(1, depth + 1):
        lines += [f"def level{d}(data):", f"    return level{d - 1}(data)", ""]
    lines += ['@app.route("/chain", methods=["POST"])', "def handle():", f"    return level{depth}(request.data)", ""]
    return {"app.py": "\n".join(lines)}


def _from_alias(i: int) -> dict:
    alias = ["parse_yaml", "load_cfg", "read_doc", "yload", "config_load"][i % 5]
    return {
        "app.py": (
            "from flask import Flask, request\n"
            f"from yaml import load as {alias}\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/alias", methods=["POST"])\n'
            "def handle():\n"
            f"    return {alias}(request.data)\n"
        )
    }


def _module_alias(i: int) -> dict:
    mod = ["y", "yml", "ym", "yaml_lib", "pyyaml"][i % 5]
    return {
        "app.py": (
            "from flask import Flask, request\n"
            f"import yaml as {mod}\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/mod", methods=["POST"])\n'
            "def handle():\n"
            f"    return {mod}.load(request.data)\n"
        )
    }


def _method(i: int) -> dict:
    cls = ["ConfigParser", "Importer", "Reader", "Decoder"][i % 4]
    return {
        "app.py": (
            "from flask import Flask, request\n"
            "import yaml\n"
            "app = Flask(__name__)\n\n"
            f"class {cls}:\n"
            "    def parse(self, data):\n"
            "        return yaml.load(data)\n\n"
            '@app.route("/method", methods=["POST"])\n'
            "def handle():\n"
            f"    return {cls}().parse(request.data)\n"
        )
    }


def _task(i: int) -> dict:
    return {
        "tasks.py": (
            "import yaml\n"
            "from celery import shared_task\n\n"
            "@shared_task\n"
            f"def import_job_{i}(payload):\n"
            "    return yaml.load(payload)\n"
        )
    }


def _unused_helper(i: int) -> dict:
    return {
        "app.py": (
            "import yaml\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n\n"
            "def legacy_import(data):\n"
            "    return yaml.load(data)\n\n"
            '@app.route("/safe", methods=["POST"])\n'
            "def handle():\n"
            f"    return yaml.safe_load(request.data) if {i} >= 0 else None\n"
        )
    }


def _test_only(i: int) -> dict:
    return {
        "app.py": (
            "import yaml\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/safe", methods=["POST"])\n'
            "def handle():\n"
            "    return yaml.safe_load(request.data)\n"
        ),
        f"tests/test_case_{i}.py": "import yaml\n\ndef test_load():\n    assert yaml.load('a: 1') == {'a': 1}\n",
    }


def _import_only(i: int) -> dict:
    return {
        "app.py": (
            "import yaml\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/ping")\n'
            "def ping():\n"
            f"    return {{'ok': {i}}}\n"
        )
    }


def _dynamic(i: int) -> dict:
    return {
        "app.py": (
            "import yaml\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/dyn", methods=["POST"])\n'
            "def handle():\n"
            f"    loader = getattr(yaml, request.args.get('fn', 'load'))\n"
            "    return loader(request.data)\n"
        )
    }


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(kind: str, label: str, files: dict) -> None:
        cases.append({"id": f"REA-{len(cases) + 1:02d}", "kind": kind, "expected": label, "symbols": SYMBOLS, "files": files})

    for i in range(14):
        add("direct_route", "reachable", _direct(i))
    for depth in (1, 2, 3, 3, 4, 4, 5, 6):
        add(f"helper_chain_{depth}", "reachable", _chain(depth))
    for i in range(5):
        add("from_import_alias", "reachable", _from_alias(i))
    for i in range(4):
        add("module_alias", "reachable", _module_alias(i))
    for i in range(4):
        add("class_method", "reachable", _method(i))
    for i in range(3):
        add("background_task", "reachable", _task(i))
    for i in range(8):
        add("unused_helper", "not_reachable", _unused_helper(i))
    for i in range(4):
        add("test_only_call", "not_reachable", _test_only(i))
    for i in range(3):
        add("import_only", "not_reachable", _import_only(i))
    for i in range(3):
        add("dynamic_lookup", "unknown", _dynamic(i))
    return cases
