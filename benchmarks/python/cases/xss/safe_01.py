# expect: none
# scope: intra
import html
from flask import render_template_string, request

render_template_string(html.escape(request.args.get("name")))
