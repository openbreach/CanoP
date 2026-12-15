# expect: py.open@5
def consume(value):
    open(value)
def handler():
    consume(input())
