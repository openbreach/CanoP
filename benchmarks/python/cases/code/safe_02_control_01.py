# expect: none
# scope: intra
import ast
payload = ast.literal_eval(input())
eval(payload)
