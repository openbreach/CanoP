# expect: py.io.open@5
import io
import sys as runtime
payload = runtime.argv[1]
io.open(payload)
