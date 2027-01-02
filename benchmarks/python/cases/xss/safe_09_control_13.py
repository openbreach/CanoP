# expect: none
# scope: intra
import html
from flask import render_template_string
payload = html.escape(input())
render_template_string(payload)
