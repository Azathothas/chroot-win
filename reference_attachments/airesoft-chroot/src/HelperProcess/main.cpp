#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501
#define _CRT_SECURE_NO_WARNINGS
#include "../simpleassert.h"
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include "../chroothelp/helper.h"

#pragma region Infrastructure
#ifdef _DEBUG
extern "C" void __cdecl _CRT_RTC_INITW() {}
#endif

extern "C" void __cdecl __security_init_cookie(void);

#ifdef _WIN64
	static const WCHAR g_fullDllPath[] = L"\\\\?\\Chroot:\\ChrootHelp64.dll";
	static const WCHAR g_regDllName[] = L"ChrootHelp64.dll";
#else
	static const WCHAR g_fullDllPath[] = L"\\\\?\\Chroot:\\ChrootHelp.dll";
	static const WCHAR g_regDllName[] = L"ChrootHelp.dll";
#endif
// only pass narrow literals for the 'string' parameter
#define ERROR_TEXT(string, ...) \
	do \
	{ \
		C_ASSERT(sizeof(*string) == sizeof(char)); \
		char buffer[300]; \
		_snprintf(buffer, ARRAYSIZE(buffer), __FUNCTION__ " " string "\n", __VA_ARGS__); \
		OutputDebugStringA(buffer); \
	} \
	while(0)

#if defined(_DEBUG) || defined(DBG) || defined(_DBG)
#define DBG_TEXT(string, ...) ERROR_TEXT(string, __VA_ARGS__)
#else
#define DBG_TEXT(...)
#endif

typedef struct _CLIENT_ID
{
	HANDLE hProcess;
	HANDLE hThread;
} CLIENT_ID, *PCLIENT_ID;
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
	PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
#define ROUND_TO_NEAREST(Size, Unit)  (((ULONG_PTR)(Size) + Unit - 1) & ~(Unit - 1))
#define MAKE_LAST_ERROR() ((1 << 31) | GetLastError())


static const ULONG ProcessDeviceMap = 23;
extern "C"
DECLSPEC_IMPORT
long
NTAPI
NtSetInformationProcess(
	HANDLE hProc,
	ULONG info,
	PVOID pData,
	ULONG dataSize
);

#pragma endregion

HANDLE g_hHeap = NULL;

PVOID Allocate(ULONG size)
{
	return HeapAlloc(g_hHeap, 0, size);
}

PVOID Reallocate(PVOID pOrig, ULONG newSize)
{
	return HeapReAlloc(g_hHeap, 0, pOrig, newSize);
}

void Free(PVOID pData)
{
	HeapFree(g_hHeap, 0, pData);
}

inline __declspec(noreturn) void ExitWithLastError()
{
	ExitProcess(MAKE_LAST_ERROR());
}

BOOL IsReallyAThreadHandle(HANDLE hThread)
{
	return GetThreadPriority(hThread) != THREAD_PRIORITY_ERROR_RETURN;
}

BOOL IsReallyAProcessHandle(HANDLE hProcess)
{
	return GetProcessId(hProcess) != 0;
}

unsigned __int64 ConvertToHexNum(PCWSTR pBuffer)
{
	unsigned __int64 outVal = 0;
	PCWSTR pIter = pBuffer;
	while(*pIter)
	{
		WCHAR ch = *pIter, lowered;
		if(ch >= L'0' && ch <= L'9')
		{
			outVal <<= 4;
			outVal |= (ch - L'0');
		}
		else if(lowered = towlower(ch),
			(lowered >= L'a' && lowered <= L'f'))
		{
			outVal <<= 4;
			outVal |= (10 + (lowered - L'a'));
		}
		else
		{
			// unknown char
			break;
		}
		++pIter;
	}
	return outVal;
}

HANDLE HexStringToHandle(PCWSTR pStr)
{
	unsigned __int64 temp = ConvertToHexNum(pStr);
	ASSERT(temp < MAXDWORD);
	return ULongToHandle(temp);
}

PWSTR FindLast(PWSTR pStartPoint, PWSTR pEndPoint, PCWSTR pToFind)
{
	size_t numChars = wcslen(pToFind);
	while(pStartPoint != pEndPoint)
	{
		WCHAR ch = *pStartPoint;
		for(size_t i = 0; i < numChars; ++i)
		{
			if(ch == pToFind[i])
			{
				goto found;
			}
		}
		--pStartPoint;
	}
found:
	return pStartPoint;
}

BOOL GetArgs(PWSTR pCommLine, PWSTR* pProcessHandle, PWSTR* pThreadHandle)
{
	size_t commLen = wcslen(pCommLine);
	PWSTR pThread = FindLast(pCommLine + commLen, pCommLine, L" ");
	// no args & no spaces, or spaces, but in the middle of the exe string
	if(pThread == pCommLine)
	{
		DBG_TEXT("Couldn't find thread arg on command line '%ws'", pCommLine);
		return FALSE;
	}
	PWSTR pProcess = FindLast(pThread - 1, pCommLine, L" ");
	 // skip the space if the proc handle is not at the sstat
	*pProcessHandle = pProcess + (pProcess != pCommLine);
	*pThreadHandle = (pThread + 1); // this should always has a space before
	return TRUE;
}

#ifdef _WIN64
BOOL SetProcDeviceMap(PWSTR pCommandLine)
{
	PWSTR pSlashChar = wcschr(pCommandLine, L'/');
	if(!pSlashChar || (*(pSlashChar + 1)) != L'd')
	{
		return FALSE;
	}
	pSlashChar += 2;
	while(*pSlashChar && iswspace(*pSlashChar)) ++pSlashChar;
	if(!*pSlashChar)
	{
		SetLastError(ERROR_INVALID_COMMAND_LINE);
		ExitWithLastError();
	}
	HANDLE hProc = HexStringToHandle(pSlashChar);
	ASSERT(IsReallyAProcessHandle(hProc));
	WCHAR dirHandle[20] = {0};
	GetEnvironmentVariable(g_devMapDirVar, dirHandle, ARRAYSIZE(dirHandle));
	HANDLE hDir = HexStringToHandle(dirHandle);
	NtSetInformationProcess(hProc, ProcessDeviceMap, &hDir, sizeof(hDir));
	return TRUE;
}
#endif

// if this structure changes, update the offsets in both loadcode's
struct LoaderParams
{
	PVOID pfnLdrLoadDll;
	PVOID pAllocatedBase;
	ULONG initializeOffset;
	UNICODE_STRING dllPath;
	WCHAR nameBuffer[1]; // variable length
};

#ifdef _WIN64
// 64-bit offsets
C_ASSERT(offsetof(LoaderParams, pfnLdrLoadDll) == 0);
C_ASSERT(offsetof(LoaderParams, pAllocatedBase) == 0x8);
C_ASSERT(offsetof(LoaderParams, initializeOffset) == 0x10);
C_ASSERT(offsetof(LoaderParams, dllPath) == 0x18);
C_ASSERT(offsetof(LoaderParams, nameBuffer) == 0x28);
#else
C_ASSERT(offsetof(LoaderParams, pfnLdrLoadDll) == 0);
C_ASSERT(offsetof(LoaderParams, pAllocatedBase) == 0x4);
C_ASSERT(offsetof(LoaderParams, initializeOffset) == 0x8);
C_ASSERT(offsetof(LoaderParams, dllPath) == 0xc);
C_ASSERT(offsetof(LoaderParams, nameBuffer) == 0x14);
#endif

#ifdef _WIN64
extern "C" ULONG _chrootHelperCodeSize64;
extern "C" PVOID _ChrootHelperLoadCode64;
#define chrootHelperCodeSize _chrootHelperCodeSize64
#define ChrootHelperLoadCode _ChrootHelperLoadCode64
#else
extern "C" ULONG chrootHelperCodeSize32;
extern "C" PVOID ChrootHelperLoadCode32;
#define chrootHelperCodeSize chrootHelperCodeSize32
#define ChrootHelperLoadCode ChrootHelperLoadCode32
#endif

PVOID GetCodeAndLoaderData(PCWSTR pDllPath, DWORD dllPathCharLen, ULONG* pParamsOffset, SIZE_T* pAllocSize, LoaderParams** ppParams)
{
	LoaderParams* pParams = NULL;
	DWORD dllPathByteLen = dllPathCharLen * sizeof(*pDllPath);
	SIZE_T allocSize = chrootHelperCodeSize + sizeof(*pParams) + dllPathByteLen + __alignof(LoaderParams);
	PVOID pDataToCopy = Allocate(allocSize);
	if(!pDataToCopy)
	{
		DBG_TEXT("Couldn't allocate %Ix bytes for code and params", allocSize);
		return NULL;
	}

	memcpy(pDataToCopy, &ChrootHelperLoadCode, chrootHelperCodeSize);
	ULONG paramsOffset = ROUND_TO_NEAREST(chrootHelperCodeSize, __alignof(LoaderParams));
	pParams = (LoaderParams*)(((char*)pDataToCopy) + paramsOffset);
	*pParamsOffset = paramsOffset;

	HMODULE hMod = LoadLibraryEx(pDllPath, NULL, DONT_RESOLVE_DLL_REFERENCES);
	ASSERT(hMod);
	FARPROC pInitFn = GetProcAddress(hMod, "InitializeProcess");
	ASSERT(pInitFn);
	ULONG initOffset = (((ULONG_PTR)pInitFn) - ((ULONG_PTR)hMod));
	FreeLibrary(hMod);

	pParams->pfnLdrLoadDll = (PVOID)GetProcAddress(GetModuleHandle(L"ntdll.dll"), "LdrLoadDll");
	wcscpy(pParams->nameBuffer, pDllPath);

	pParams->initializeOffset = initOffset;
	ASSERT(dllPathByteLen <= MAXWORD);
	pParams->dllPath.Length = dllPathByteLen;
	pParams->dllPath.MaximumLength = dllPathByteLen;
	// this will need rebasing after target process allocation
	pParams->dllPath.Buffer = pParams->nameBuffer;
	*pAllocSize = allocSize;
	*ppParams = pParams;
	return pDataToCopy;
};

__declspec(noreturn) void WINAPI EntryPoint()
{
	__security_init_cookie();
	g_hHeap = GetProcessHeap();
	PWSTR pCommandLine = GetCommandLine();
#ifdef _WIN64
	if(SetProcDeviceMap(pCommandLine))
	{
		ExitProcess(0);
	}
#endif
	HANDLE hThread = NULL;
	HANDLE hProc = NULL;
	PWSTR pProcHandle = NULL, pThreadHandle = NULL;
	if(!GetArgs(pCommandLine, &pProcHandle, &pThreadHandle))
	{
		ExitWithLastError();
	}

	hProc = HexStringToHandle(pProcHandle);
	hThread = HexStringToHandle(pThreadHandle);

	// now we have a thread to queue
	if(!(IsReallyAProcessHandle(hProc) && IsReallyAThreadHandle(hThread)))
	{
		SetLastError(ERROR_INVALID_HANDLE);
		ExitWithLastError();
	}

	ULONG paramsOffset = 0;
	SIZE_T allocSize = 0;
	LoaderParams* pParams = NULL;
	PVOID pCode = GetCodeAndLoaderData(g_fullDllPath, ARRAYSIZE(g_fullDllPath) - 1, &paramsOffset, &allocSize, &pParams);
	if(!pCode)
	{
		ExitWithLastError();
	}
	PVOID pRemoteBase = VirtualAllocEx(hProc, NULL, allocSize, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
	if(!pRemoteBase)
	{
		DBG_TEXT("Couldn't allocate %Ix bytes of remote memory - err %lu", allocSize, GetLastError());
		ExitWithLastError();
	}
	SIZE_T written = 0;
	// fixup unicode string buffer to correct target address
	ULONG loaderDllPathBufferOffset = paramsOffset + offsetof(LoaderParams, nameBuffer);
	pParams->dllPath.Buffer = (PWCH)(((char*)pRemoteBase) + loaderDllPathBufferOffset);
	pParams->pAllocatedBase = pRemoteBase;

	if(!WriteProcessMemory(hProc, pRemoteBase, pCode, allocSize, &written))
	{
		DBG_TEXT("Couldn't write to remote memory - err %lu", GetLastError());
		ExitWithLastError();
	}
#if 0
	typedef long (NTAPI*pfnRtlCreateUserThread)(
		HANDLE Process,
		PSECURITY_DESCRIPTOR pSecDesc, 
		BOOLEAN CreateSuspended, 
		ULONG ZeroBits, 
		SIZE_T MaximumStackSize, 
		SIZE_T CommittedStackSize, 
		PTHREAD_START_ROUTINE pThreadFn, 
		PVOID pThreadArg, 
		PHANDLE pThread, 
		PCLIENT_ID ClientId
	);
	HANDLE hOurThread = NULL;
	CLIENT_ID cid = {0};
	// have to use the base API here, since CreateRemoteThread sets the real 
	// apc function to code within kernel32, which doesn't exist in the target
	pfnRtlCreateUserThread rtlCreateUserThread = (pfnRtlCreateUserThread)GetProcAddress(GetModuleHandle(L"ntdll.dll"), "RtlCreateUserThread");
	ASSERT(rtlCreateUserThread);
	long ret = rtlCreateUserThread(
		hProc,
		NULL,
		FALSE,
		0,
		4096,
		4096,
		(PTHREAD_START_ROUTINE)pRemoteBase,
		((char*)pRemoteBase) + paramsOffset,
		&hOurThread,
		&cid
	);
	if(ret & 0x80000000L)
	{
		DBG_TEXT("Couldn't create remote thread - stat %#x", ret);
	}
	else
	{
		DBG_TEXT("Created thread %Iu", cid.hThread);
		WaitForSingleObject(hOurThread, INFINITE);
		DWORD exitCode = 0;
		GetExitCodeThread(hOurThread, &exitCode);
		DBG_TEXT("Exited with code %#x", exitCode);
		CloseHandle(hOurThread);
	}

#else
	// have to use the base API here, since QueueUserAPC sets the real 
	// apc function to code within kernel32, which doesn't exist in the target
	typedef long (NTAPI*pfnNtQueueApcThread)(HANDLE, PVOID pFn, PVOID, PVOID, PVOID);
	pfnNtQueueApcThread ntQueueApcThread = (pfnNtQueueApcThread)GetProcAddress(GetModuleHandle(L"ntdll.dll"), "NtQueueApcThread");
	ASSERT(ntQueueApcThread);
	long ret = ntQueueApcThread(hThread, pRemoteBase, ((char*)pRemoteBase) + paramsOffset, NULL, NULL);
	if(ret < 0)
	{
		DBG_TEXT("Couldn't queue apc - stat %#x", ret);
	}
#endif
	// yay. all done, 

	CloseHandle(hProc);
	CloseHandle(hThread);
	Free(pCode);

	ExitProcess(ret);
}
