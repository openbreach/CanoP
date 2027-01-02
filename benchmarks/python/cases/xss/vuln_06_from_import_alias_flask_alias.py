# expect: flask.render_template_string@6
# scope: intra
from flask import render_template_string as render
from sys import argv as args
payload = args[1]
render(payload)
