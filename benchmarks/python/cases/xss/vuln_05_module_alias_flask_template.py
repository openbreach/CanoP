# expect: flask.render_template_string@6
# scope: intra
from flask import render_template_string
import sys as runtime
payload = runtime.argv[1]
render_template_string(payload)
