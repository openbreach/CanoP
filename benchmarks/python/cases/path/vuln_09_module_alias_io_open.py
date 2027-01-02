# expect: py.io.open@6
# scope: intra
import io
import sys as runtime
payload = runtime.argv[1]
io.open(payload)
