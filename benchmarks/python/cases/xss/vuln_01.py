# expect: flask.render_template_string@5
# scope: intra
from flask import render_template_string, request

render_template_string(request.args.get("name"))
