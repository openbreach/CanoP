# expect: py.subprocess.run@4
# scope: intra
import subprocess
subprocess.run(args='ls ' + input(), shell=True)
