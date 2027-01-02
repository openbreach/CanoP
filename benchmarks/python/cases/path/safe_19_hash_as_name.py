# expect: none
# scope: intra
import hashlib
name = hashlib.sha256(input().encode()).hexdigest()
open(f'cache/{name}')
