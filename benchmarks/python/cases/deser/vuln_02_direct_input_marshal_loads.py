# expect: py.marshal@4
import marshal
payload = input()
marshal.loads(payload)
