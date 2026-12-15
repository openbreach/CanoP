# expect: py.requests.get@5
from requests import get as fetch
from flask import request as web_request
payload = web_request.json['user']['name']
fetch(payload)
