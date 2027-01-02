# expect: py.subprocess.getoutput@4
# scope: intra
import subprocess
subprocess.getoutput('ls ' + input())
