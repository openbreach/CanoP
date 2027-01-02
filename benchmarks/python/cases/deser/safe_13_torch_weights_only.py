# expect: none
# scope: intra
import torch
torch.load(input(), weights_only=True)
