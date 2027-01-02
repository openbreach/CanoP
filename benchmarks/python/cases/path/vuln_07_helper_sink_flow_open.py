# expect: py.open@6
# scope: inter-function
def consume(value):
    open(value)
def handler():
    consume(input())
