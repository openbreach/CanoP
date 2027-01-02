# expect: py.httpx.get@7
# scope: inter-function
import httpx
def consume(value):
    httpx.get(value)
def handler():
    consume(input())
