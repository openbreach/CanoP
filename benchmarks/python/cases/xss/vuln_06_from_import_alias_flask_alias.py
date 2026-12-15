# expect: flask.render_template_string@5
from flask import render_template_string as render
from sys import argv as args
payload = args[1]
render(payload)
