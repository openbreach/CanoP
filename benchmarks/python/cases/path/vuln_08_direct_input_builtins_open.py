# expect: py.builtins.open@4
import builtins
payload = input()
builtins.open(payload)
