# expect: ldap3.search@7
# scope: inter-function
import ldap3
def build(name):
    return '(cn=%s)' % name
def find(connection):
    connection.search('dc=example', build(input()))
