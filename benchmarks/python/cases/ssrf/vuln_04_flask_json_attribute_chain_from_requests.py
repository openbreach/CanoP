# expect: py.requests.get@6
# scope: intra
from requests import get as fetch
from flask import request as web_request
payload = web_request.json['user']['name']
fetch(payload)
