# expect: py.requests.get@5
# scope: inter-file
from flask import request
from helper import fetch
fetch(request.args["url"])
