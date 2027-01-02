# expect: flask.render_template_string@6
# scope: intra
from flask import render_template_string as render
from flask import request as web_request
payload = web_request.json['user']['name']
render(payload)
