# expect: none
# scope: intra
import os
answer = input()
os.system('ls -l' if answer else 'ls')
