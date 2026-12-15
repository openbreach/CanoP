# expect: flask.render_template_string@5
from flask import render_template_string as render
from flask import request as web_request
payload = web_request.json['user']['name']
render(payload)
