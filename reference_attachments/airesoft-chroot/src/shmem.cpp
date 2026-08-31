#include "stdafx.h"
#include "shmem.h"
#include "service.h"
#include "shared.h"
#include <cstring>

static DWORD SizeofString(PCWSTR str)
{
	return (wcslen(str) + 1) * sizeof(WCHAR);
}

static DWORD CalculateSharedMemorySize(const CmdLineArgs& args)
{
	DWORD req = sizeof(SharedMemoryHeader);
	// length of all the arg strings
	for(int i = 0; i < args.numProcArgs; ++i)
	{
		req += SizeofString(args.ppProgArgs[i]);
	}
	// plus the dir
	req += SizeofString(args.pDir);
	// we want the nul of the user name, but not of the password
	req += (args.userName.length() + 1)* sizeof(WCHAR);
	req += args.password.length() * sizeof(WCHAR);
	return req;
}

static void PopulateSharedMemory(PVOID pMem, const CmdLineArgs& args)
{
	SharedMemoryHeader* pSharedHeader = static_cast<SharedMemoryHeader*>(pMem);
	char* pIter = static_cast<char*>(pMem), *pBase = pIter;
	pIter += sizeof(*pSharedHeader);
	pSharedHeader->numArgs = args.numProcArgs;
	pSharedHeader->argsOffset = Safe_Cast<DWORD>(pIter - pBase);
	// args
	for(int i = 0; i < args.numProcArgs; ++i)
	{
		PCWSTR pStr = args.ppProgArgs[i];
		DWORD stringBytes = SizeofString(pStr);
		memcpy(pIter, pStr, stringBytes);
		pIter += stringBytes;
	}
	// directory
	DWORD stringBytes = SizeofString(args.pDir);
	pSharedHeader->directoryOffset = Safe_Cast<DWORD>(pIter - pBase);
	memcpy(pIter, args.pDir, stringBytes);
	pIter += stringBytes;
	// username
	pSharedHeader->userOffset = Safe_Cast<DWORD>(pIter - pBase);
	stringBytes = (args.userName.length() + 1) * sizeof(WCHAR);
	memcpy(pIter, args.userName.c_str(), stringBytes);
	pIter += stringBytes;
	// password
	pSharedHeader->passOffset = Safe_Cast<DWORD>(pIter - pBase);
	stringBytes = args.userName.length() * sizeof(WCHAR);
	pSharedHeader->passLen = stringBytes;
	memcpy(pIter, args.userName.c_str(), stringBytes);
}

BOOL CreateAndMapSharedMemory(const CmdLineArgs& args, SharedMemory& shMem)
{
	DWORD sizeReq = CalculateSharedMemorySize(args);
	WinType<> hMem(CreateFileMapping(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeReq, NULL), &CloseHandle);
	if(!*hMem)
	{
		DBG_TEXT("Failed to create file mapping - %lu", GetLastError());
		return FALSE;
	}
	PVOID pMem = MapViewOfFileEx(*hMem, FILE_MAP_WRITE, 0, 0, 0, NULL);
	if(!pMem)
	{
		DBG_TEXT("Couldn't map shared memory - %lu", GetLastError());
		return FALSE;
	}
	PopulateSharedMemory(pMem, args);
	shMem.pMem.Init(pMem, &UnmapViewOfFile);
	shMem.hMem.Swap(hMem);
	return TRUE;
}