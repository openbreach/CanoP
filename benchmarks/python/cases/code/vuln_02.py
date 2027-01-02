# expect: py.eval@6
# scope: inter-function
def identity(value):
    return value

eval(identity(input()))
