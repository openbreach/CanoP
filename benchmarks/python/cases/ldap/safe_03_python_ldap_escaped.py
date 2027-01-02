# expect: none
# scope: intra
import ldap
from ldap.filter import escape_filter_chars
client = ldap.initialize('ldap://example.com')
client.search_s('dc=example', ldap.SCOPE_SUBTREE, '(cn=' + escape_filter_chars(input()) + ')')
