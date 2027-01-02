# expect: django.mark_safe@5
# scope: intra
from django.utils.safestring import mark_safe
payload = input()
mark_safe(payload)
