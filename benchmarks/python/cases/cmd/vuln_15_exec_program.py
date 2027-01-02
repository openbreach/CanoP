# expect: py.os.execvp@5
# scope: intra
import os
program = input()
os.execvp(program, [program])
