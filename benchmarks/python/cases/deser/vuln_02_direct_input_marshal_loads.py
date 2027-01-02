# expect: py.marshal@5
# scope: intra
import marshal
payload = input()
marshal.loads(payload)
