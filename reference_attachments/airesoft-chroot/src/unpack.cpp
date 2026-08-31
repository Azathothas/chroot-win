#include "stdafx.h"
#include "unpack.h"
//#include "resource.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <process.h>
#include "messages.h"
#include "undeclared.h"

// Why did I think unpacking was a good thing to do?
// God knows, so it's been junked
//static BOOL Unpack64BitVersion(std::wstring& newFileLocation)
//{
//	// could just have used GMH(null)
//	// but if it will be later spun
//	// into a library that might be wrong
//	HMODULE hMod = NULL;
//	if(!GetModuleHandleEx(
//		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
//		reinterpret_cast<LPWSTR>(&Unpack64BitVersion),
//		&hMod)
//	)
//	{
//		return FALSE;
//	}
//	HRSRC hRes = FindResource(hMod, MAKEINTRESOURCE(SIXTYFOURBIT_RESOURCE_ID), RT_RCDATA);
//	if(!hRes)
//	{
//		ERROR_TEXT("Couldn't find required service resource - %lu", GetLastError());
//		return FALSE;
//	}
//	HGLOBAL hGlob = LoadResource(hMod, hRes);
//	PVOID pExe = LockResource(hGlob);
//	ULONG exeSize = SizeofResource(hMod, hRes);
//	ASSERT(pExe && exeSize);
//
//	PWSTR pTempFileBuffer = _wtempnam(NULL, L"64b");
//	if(!pTempFileBuffer)
//	{
//		DBG_TEXT("Couldn't generate temporary name!");
//		return FALSE;
//	}
//	newFileLocation = pTempFileBuffer;
//	free(pTempFileBuffer);
//	PCWSTR pTempFile = newFileLocation.c_str();
//
//	WinType<> hFile(
//		CreateFile(
//			pTempFile,
//			GENERIC_WRITE,
//			FILE_SHARE_DELETE,
//			NULL,
//			CREATE_NEW,
//			FILE_ATTRIBUTE_NORMAL,
//			NULL
//		), 
//		&CloseHandle
//	);
//	if(*hFile == INVALID_HANDLE_VALUE)
//	{
//		ERROR_TEXT("Couldn't create temporary file %S, error %lu", pTempFile, GetLastError());
//		return FALSE;
//	}
//	DWORD bytes = 0;
//	BOOL bRet = WriteFile(*hFile, pExe, exeSize, &bytes, NULL);
//	if(!bRet)
//	{
//		ERROR_TEXT("Couldn't write temporary file, error %lu", GetLastError());
//		DeleteFile(pTempFile);
//	}
//	return bRet;
//}

bool GetExeFileName(std::wstring& exePath)
{
	exePath.resize(MAX_PATH);
	DWORD writtenSize = 0;
	DWORD timesRound = 0;
	while(timesRound++ < 3)
	{
		DWORD currentBufferChars = exePath.size();
		writtenSize = GetModuleFileName(NULL, &exePath[0], currentBufferChars);
		if(writtenSize == currentBufferChars)
		{
			exePath.resize(writtenSize * 2);
		}
		else if(!writtenSize)
		{
			DBG_TEXT("GetModuleFileName failed! - err = %lu", GetLastError());
			exePath.clear();
		}
		else
		{
			exePath.resize(writtenSize);
			break;
		}
	}
	if(timesRound == 3) 
	{
		DBG_TEXT("Couldn't get module name after 3 attempts, failing");
		exePath.clear();
	}
	return !exePath.empty();
}

void GetCurrentExeFolder(std::wstring& exeFolder)
{
	if(GetExeFileName(exeFolder))
	{
		size_t lastDirChar = exeFolder.find_last_of(L"\\/");
		ASSERT(lastDirChar != std::wstring::npos);
		exeFolder.erase(lastDirChar + 1);
	}
}

int Run64BitVersion(int argc, wchar_t** argv)
{
	std::wstring exeDir;
	GetCurrentExeFolder(exeDir);
	SetCurrentDirectory(exeDir.c_str());
	exeDir += L"chroot64.exe";
	argv[0] = const_cast<PWSTR>(exeDir.c_str());
	errno = 0;
	intptr_t ret = _wspawnv(_P_WAIT, argv[0], argv);
	if(ret == -1)
	{
		DWORD error = 0;
		_get_doserrno(&error);
		DisplayError("Couldn't run native version", error);
	}
	return static_cast<int>(ret);
}

std::wstring ExpandEnvString(LPCWSTR pStr)
{
	DWORD req = ExpandEnvironmentStrings(pStr, NULL, 0) + 1;
	std::wstring expanded(req, 0);
	req = ExpandEnvironmentStrings(pStr, &expanded[0], req);
	expanded.resize(req - 1);
	return expanded;
}

std::wstring GetFullPath(const std::wstring& path)
{
	DWORD req = GetFullPathName(path.c_str(), 0, NULL, NULL);
	std::wstring fullName(req, 0);
	fullName.resize(GetFullPathName(path.c_str(), req, &fullName[0], NULL));
	return fullName;
}
