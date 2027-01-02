# expect: none
# scope: intra
import json
from flask import request
json.loads(request.data)
