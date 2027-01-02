# expect: none
# scope: intra
import subprocess

subprocess.run(["echo", input()], check=True)
