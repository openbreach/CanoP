# expect: none
# scope: intra
from os.path import basename as leaf_name
path = leaf_name(input())
open(path)
