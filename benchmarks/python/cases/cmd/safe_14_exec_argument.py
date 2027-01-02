# expect: none
# scope: intra
import os
os.execvp('ls', ['ls', input()])
