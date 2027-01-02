# expect: markupsafe.markup@7
# scope: inter-function
from markupsafe import Markup
def consume(value):
    Markup(value)
def handler():
    consume(input())
