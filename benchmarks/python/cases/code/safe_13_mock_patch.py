# expect: none
# scope: intra
from unittest import mock
from flask import Flask
@mock.patch('app.client')
def check(client):
    eval(client)
