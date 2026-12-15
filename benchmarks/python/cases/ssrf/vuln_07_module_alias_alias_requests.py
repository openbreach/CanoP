# expect: py.requests.get@5
import requests as http_client
import sys as runtime
payload = runtime.argv[1]
http_client.get(payload)
