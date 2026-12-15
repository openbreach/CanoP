# expect: py.httpx.get@5
import httpx
from sys import stdin as stream
payload = stream.read()
httpx.get(payload)
