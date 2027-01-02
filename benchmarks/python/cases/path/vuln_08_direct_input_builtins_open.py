# expect: py.builtins.open@5
# scope: intra
import builtins
payload = input()
builtins.open(payload)
