# expect: none
# scope: intra
import ldap3
from ldap3.utils.conv import escape_filter_chars
connection = ldap3.Connection('ldap.example.com')
name = escape_filter_chars(input())
connection.search('dc=example', f'(uid={name})')
