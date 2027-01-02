# expect: none
# scope: intra
from flask import request
from myapp.jobs import worker
worker.execute(request.args["job"])
