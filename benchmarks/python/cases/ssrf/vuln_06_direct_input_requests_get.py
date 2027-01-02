# expect: py.requests.get@5
# scope: intra
import requests
payload = input()
requests.get(payload)
