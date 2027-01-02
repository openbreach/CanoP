# expect: flask.redirect@6
# scope: intra
from flask import redirect
from sys import stdin as stream
payload = stream.read()
redirect(payload)
