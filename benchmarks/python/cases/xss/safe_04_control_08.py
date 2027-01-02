# expect: none
# scope: intra
from markupsafe import escape
from flask import render_template_string
payload = escape(input())
render_template_string(payload)
