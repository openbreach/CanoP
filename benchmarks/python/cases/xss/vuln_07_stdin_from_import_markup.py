# expect: markupsafe.markup@6
# scope: intra
from markupsafe import Markup
from sys import stdin as stream
payload = stream.read()
Markup(payload)
