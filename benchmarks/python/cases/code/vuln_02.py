# expect: CANOP-TAINT-CODE-INJECTION@5
def identity(value):
    return value

eval(identity(input()))
