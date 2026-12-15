# expect: django.mark_safe@4
from django.utils.safestring import mark_safe
payload = input()
mark_safe(payload)
