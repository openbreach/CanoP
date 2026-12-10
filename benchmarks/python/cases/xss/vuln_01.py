# expect: flask.render_template_string@4
from flask import render_template_string, request

render_template_string(request.args.get("name"))
