# expect: py.pickle@5
from pickle import loads as decode
from sys import stdin as stream
payload = stream.read()
decode(payload)
