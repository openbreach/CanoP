# expect: py.pickle@6
# scope: intra
from pickle import loads as decode
from sys import stdin as stream
payload = stream.read()
decode(payload)
