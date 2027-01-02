# expect: py.requests.get@6
# scope: intra
from requests import get as fetch
from sys import argv as args
payload = args[1]
fetch(payload)
