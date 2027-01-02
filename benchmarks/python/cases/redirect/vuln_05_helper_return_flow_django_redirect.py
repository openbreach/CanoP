# expect: django.redirect@9
# scope: inter-function
from django.shortcuts import redirect
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
redirect(payload)
