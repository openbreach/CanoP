# expect: jinja2.from_string@6
# scope: intra
from flask import request
from jinja2 import Environment
environment = Environment(autoescape=True)
environment.from_string(source=request.form['text'])
