# expect: py.open@5
# scope: inter-file
from flask import request
from helper import upload_path
open(upload_path(request.args["name"]))
