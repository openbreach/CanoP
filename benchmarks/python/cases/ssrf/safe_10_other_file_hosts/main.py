# expect: none
# scope: inter-file
import requests
from flask import request
from helper import allowed_url
requests.get(allowed_url(request.args["url"]), timeout=5)
