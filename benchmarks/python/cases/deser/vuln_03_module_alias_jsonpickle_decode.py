# expect: py.jsonpickle@5
import jsonpickle
import sys as runtime
payload = runtime.argv[1]
jsonpickle.decode(payload)
