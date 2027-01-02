# expect: django.redirect@6
# scope: intra
import django.shortcuts as shortcuts
from sys import argv as args
payload = args[1]
shortcuts.redirect(payload)
