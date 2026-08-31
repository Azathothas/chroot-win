format MS COFF

section '.rdata' data readable

; if these offsets change, change the C_ASSERTs in HelperProcess's main.cpp
; Passed in struct is
; PVOID pfnLdrLoadDll ; offset 0
; PVOID pAllocatedSpace ; offset 0x4
; ULONG offset ; offset 0x8
; UNICODE_STRING dllPath ; offset 0xc
; WCHAR nameBuffer[] ; variable length, offset 0x14

; Note this isn't an APC func of the type QueueUserAPC expects with 1 parameter
; It's an NtQueueAPCThread type of APC that takes 3 parameters, hence the ret 12
public _ChrootHelperLoadCode32
_ChrootHelperLoadCode32:
push ebp
mov ebp, esp
sub esp, 12
; get passed in struct pointer
mov eax, [ebp + 8]
; save offset of allocated memory on the stack
mov ecx, [eax + 4]
mov [ebp - 12], ecx
; likewise the offset of init
mov ecx, [eax + 8]
mov [ebp - 8], ecx
; get spot of returned handle
lea ecx, [ebp - 4]
; push it
push ecx
; edx = LdrLoadDll ptr
mov edx, [eax]
; get ptr to dllPath
lea ecx, [eax + 0xc]
push ecx ; push unicode string
push 0 ; flags
push 0 ; Search Path
call edx ; call LdrLoadDll

test eax, eax ; if it failed
jl exit; exit

; otherwise
mov eax, [ebp - 4] ; returned module handle
add eax, [ebp - 8] ; offset of initialize
mov ecx, [ebp - 12] ; ptr to allocated memory
; now we do stack cleanup so we can just jmp to the init function, and so it'll return to our caller
; this lets us free this but of memory we're currently using
leave
; now we need to setup the argument, this basically overwrites our argument
mov [esp + 4], ecx
jmp eax ; call init function

exit:
; exit the proc
leave
ret 12
_ChrootHelperLoadCode32End:

public _chrootHelperCodeSize32
_chrootHelperCodeSize32 dd (_ChrootHelperLoadCode32End - _ChrootHelperLoadCode32)

; for SAFESEH
@feat.00 = 1 
public static @feat.00
