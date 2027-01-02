# expect: py.jsonpickle@6
# scope: intra
import jsonpickle
import sys as runtime
payload = runtime.argv[1]
jsonpickle.decode(payload)
