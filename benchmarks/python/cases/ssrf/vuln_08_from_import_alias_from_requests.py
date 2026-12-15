# expect: py.requests.get@5
from requests import get as fetch
from sys import argv as args
payload = args[1]
fetch(payload)
