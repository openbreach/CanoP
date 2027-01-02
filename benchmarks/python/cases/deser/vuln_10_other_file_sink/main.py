# expect: py.pickle@5
# scope: inter-file
from flask import request
from helper import load
load(request.data)
