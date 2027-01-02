# expect: py.requests.get@6
# scope: intra
import requests as http_client
import sys as runtime
payload = runtime.argv[1]
http_client.get(payload)
