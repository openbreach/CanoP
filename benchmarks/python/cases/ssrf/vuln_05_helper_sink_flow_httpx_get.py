# expect: py.httpx.get@6
import httpx
def consume(value):
    httpx.get(value)
def handler():
    consume(input())
