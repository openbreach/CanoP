# helper
import shlex
def listing(folder):
    return "ls " + shlex.quote(folder)
