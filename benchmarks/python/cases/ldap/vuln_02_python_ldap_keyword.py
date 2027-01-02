# expect: ldap.search_s@5
# scope: intra
import ldap
client = ldap.initialize('ldap://example.com')
client.search_s('dc=example', ldap.SCOPE_SUBTREE, filterstr='(cn=' + input() + ')')
