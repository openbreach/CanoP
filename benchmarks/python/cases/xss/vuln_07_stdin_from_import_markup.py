# expect: markupsafe.markup@5
from markupsafe import Markup
from sys import stdin as stream
payload = stream.read()
Markup(payload)
