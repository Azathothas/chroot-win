format MS64 COFF

section '.rdata' data readable

; if these offsets change, change the C_ASSERTs in HelperProcess's main.cpp
; Passed in struct is
; PVOID pfnLdrLoadDll ; offset 0
; PVOID pAllocatedSpace; offset 0x8
; ULONG initializeOffset ; offset 0x10
; UNICODE_STRING dllPath ; offset 0x18
; WCHAR nameBuffer[] ; variable length, offset 0x28

; Note this isn't an APC func of the type QueueUserAPC expects with 1 parameter
; It's an NtQueueAPCThread type of APC that takes 3 parameters
public _ChrootHelperLoadCode64
_ChrootHelperLoadCode64:
; save non-volatile registers
push rdi
sub rsp, 0x30 ; space for returned handle, shadow parameters

lea r9, [rsp + 0x20] ; spot for returned handle, last arg
mov rdi, rcx ; save struct ptr in non-volatile reg
mov rax, [rcx] ; LdrLoadDll address
lea r8, [rcx + 0x18] ; r8 = dllPath, third arg
xor rdx, rdx ; arg 2
xor rcx, rcx ; arg 1
call rax

test eax, eax ; if it failed
jl exit ; exit

;otherwise
mov rax, [rsp + 0x20] ; returned dll handle
mov edx, [rdi + 0x10] ; get init offset
add rax, rdx ; add on the offset
mov rcx, [rdi + 0x8] ; get allocated memory ptr, first arg
add rsp, 0x30 ; do function cleanup, this is so we can jump to the init fn...
pop rdi ; ...rather than call it, this lets us free the memory we allocated for it
jmp rax ; call the init function

exit:
add rsp, 0x30
pop rdi
retn
_ChrootHelperLoadCode64End:

public _chrootHelperCodeSize64
_chrootHelperCodeSize64 dd (_ChrootHelperLoadCode64End - _ChrootHelperLoadCode64)
