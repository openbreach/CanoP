# expect: flask.render_template_string@9
# scope: inter-function
from flask import render_template_string
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
render_template_string(payload)
