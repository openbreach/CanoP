# expect: py.httpx.get@6
# scope: intra
import httpx
from sys import stdin as stream
payload = stream.read()
httpx.get(payload)
