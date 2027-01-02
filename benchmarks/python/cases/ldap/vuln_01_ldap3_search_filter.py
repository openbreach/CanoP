# expect: ldap3.search@7
# scope: intra
import ldap3
from flask import request
connection = ldap3.Connection('ldap.example.com')
name = request.args['name']
connection.search('dc=example', f'(uid={name})')
