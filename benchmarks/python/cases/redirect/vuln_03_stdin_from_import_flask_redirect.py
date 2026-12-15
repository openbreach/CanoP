# expect: flask.redirect@5
from flask import redirect
from sys import stdin as stream
payload = stream.read()
redirect(payload)
