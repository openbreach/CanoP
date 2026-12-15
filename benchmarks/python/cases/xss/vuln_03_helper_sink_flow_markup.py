# expect: markupsafe.markup@6
from markupsafe import Markup
def consume(value):
    Markup(value)
def handler():
    consume(input())
