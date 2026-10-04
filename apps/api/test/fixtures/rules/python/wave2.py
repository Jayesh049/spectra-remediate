# Fixtures for the Python rules added in coverage wave 2: eval, LDAP, XPath, NoSQL, open redirect
# and XXE.
import ast

import ldap
from flask import Flask, jsonify, redirect, request, url_for
from ldap.filter import escape_filter_chars
from lxml import etree
from pymongo import MongoClient

app = Flask(__name__)
users = MongoClient().app.users
directory = ldap.initialize("ldaps://directory.example.org")


@app.route("/calc")
def calc():
    expression = request.args.get("expr", "")
    # ruleid: aise.python.codei.tainted-eval
    result = eval(expression)
    # ok: aise.python.codei.tainted-eval
    literal = ast.literal_eval(expression)
    return jsonify(result=result, literal=literal)


@app.route("/people")
def people():
    name = request.args.get("name", "")
    # ruleid: aise.python.ldapi.tainted-filter
    found = directory.search_s("ou=people,dc=example,dc=org", ldap.SCOPE_SUBTREE, "(uid=" + name + ")")
    # ok: aise.python.ldapi.tainted-filter
    safe = directory.search_s("ou=people,dc=example,dc=org", ldap.SCOPE_SUBTREE, "(uid=" + escape_filter_chars(name) + ")")
    return jsonify(found=len(found), safe=len(safe))


@app.route("/book")
def book():
    tree = etree.parse("catalogue.xml")
    title = request.args.get("title", "")
    # ruleid: aise.python.xpathi.tainted-expression
    prices = tree.xpath("//book[title='" + title + "']/price/text()")
    # ok: aise.python.xpathi.tainted-expression
    same = tree.xpath("//book[title=$title]/price/text()", title=title)
    return jsonify(prices=prices, same=same)


@app.route("/login", methods=["POST"])
def login():
    # ruleid: aise.python.nosqli.tainted-filter
    user = users.find_one(request.json)
    # ok: aise.python.nosqli.tainted-filter
    named = users.find_one({"name": str(request.json.get("name"))})
    return jsonify(found=bool(user or named))


@app.route("/done")
def done():
    target = request.args.get("next", "/")
    # ruleid: aise.python.redirect.tainted-url
    return redirect(target)


@app.route("/post")
def post():
    post_id = request.args.get("id")
    # ok: aise.python.redirect.tainted-url
    return redirect(f"blog/{post_id}")


@app.route("/home")
def home():
    # ok: aise.python.redirect.tainted-url
    return redirect(url_for("index", tab=request.args.get("tab")))


@app.route("/plugin")
def plugin():
    import importlib

    # ruleid: aise.python.codei.tainted-eval
    module = importlib.import_module(request.args.get("name"))
    return jsonify(name=module.__name__)


@app.route("/prefs", methods=["POST"])
def prefs():
    from flask import session

    # ruleid: aise.python.trust.tainted-session
    session["role"] = request.form.get("role")
    # ok: aise.python.trust.tainted-session
    session["visits"] = 1
    return jsonify(ok=True)


def parse_upload(data):
    # ruleid: aise.python.xxe.entity-resolution
    parser = etree.XMLParser(resolve_entities=True)
    # ok: aise.python.xxe.entity-resolution
    safe = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(data, parser), safe
