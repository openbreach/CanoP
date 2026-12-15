# expect: django.redirect@5
import django.shortcuts as shortcuts
from sys import argv as args
payload = args[1]
shortcuts.redirect(payload)
