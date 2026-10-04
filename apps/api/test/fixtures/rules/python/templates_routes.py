# Fixtures for the deeper Python coverage: route parameters, template injection, mark_safe and Django raw SQL.
from django.db.models.expressions import RawSQL
from django.utils.safestring import mark_safe
from fastapi import Depends, FastAPI
from flask import Flask, render_template_string, request
from jinja2 import Template
from markupsafe import Markup

app = Flask(__name__)
api = FastAPI()


@app.route("/hello/<name>")
def hello(name):
    # ruleid: aise.python.ssti.tainted-template
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/hello-safe/<name>")
def hello_safe(name):
    # ok: aise.python.ssti.tainted-template
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/users/<int:user_id>")
def user(user_id):
    # ok: aise.python.sqli.tainted-sql-string
    cur.execute("SELECT * FROM users WHERE id = " + str(user_id))


@app.route("/greeting")
def greeting():
    # ruleid: aise.python.ssti.tainted-template
    template = Template(request.args.get("tpl"))
    # ruleid: aise.python.xss.unescaped-markup
    return Markup("<p>" + request.args.get("msg") + "</p>")


@api.get("/items")
def items(q: str, limit: int = 10, db=Depends(get_db)):
    # ruleid: aise.python.sqli.tainted-sql-string
    db.execute("SELECT * FROM items WHERE name = '" + q + "' LIMIT " + str(limit))


def profile(request):
    bio = request.GET.get("bio")
    # ruleid: aise.python.xss.unescaped-markup
    context = {"bio": mark_safe(bio)}
    order = request.GET.get("order")
    # ruleid: aise.python.sqli.tainted-sql-string
    rows = User.objects.annotate(rank=RawSQL("SELECT rank FROM ranks ORDER BY " + order, []))
    # ok: aise.python.xss.unescaped-markup
    title = mark_safe("<h1>Profile</h1>")
    return context
