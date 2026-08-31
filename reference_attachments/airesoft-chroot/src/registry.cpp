#include "stdafx.h"
#include "registry.h"
#include "messages.h"
#include <algorithm>
#include <sstream>
#include <vector>
#include <process.h>
#include "unpack.h"
#include "./chroothelp/helper.h"

static const PCWSTR g_pRegStems[] = {L"\\Root", L"\\CurrentUser", L"\\Machine", L"\\Users"};
C_ASSERT(ARRAYSIZE(g_pRegStems) == ARRAYSIZE(CmdLineArgs().registry));

HKEY DetermineRootKey(std::wstring& regPath)
{
	WCHAR first4[4] = {0};
	std::transform(regPath.begin(), regPath.begin() + 4, first4, &towlower);
	DWORD charsToSkip = 5;
	HKEY root = NULL;
	if(memcmp(first4, L"hklm", 8) == 0)
	{
		root = HKEY_LOCAL_MACHINE;
	}
	else if(memcmp(first4, L"hkcu", 8) == 0)
	{
		root = HKEY_CURRENT_USER;
	}
	else if(memcmp(first4, L"hkcr", 8) == 0)
	{
		root = HKEY_CLASSES_ROOT;
	}
	else if(memcmp(first4, L"hku\\", 8) == 0)
	{
		root = HKEY_USERS;
		charsToSkip = 4;
	}
	else
	{
		std::string converted(regPath.begin(), regPath.begin() + 4);
		DisplayError(std::string("Found invalid registry prefix - ") + converted);
		exit(1);
	}
	// don't need the stem now we know what it is
	regPath.erase(0, charsToSkip);
	return root;
}

void ParseRegistryCommandLineEntry(CmdLineArgs& args, PCWSTR pArg, PWSTR*& ppRemainingArgs)
{
	PCWSTR pArgIter = pArg;
	WCHAR secondChar = towlower(*(pArgIter++));
	bool createRegKeys = false;
	switch(secondChar)
	{
		case L'n':
		{
			args.inheritRegJails = false;
		}
		break;
		case L'p':
		{
			args.persistRegKeys = true;
		}
		break;
		case L'f':
		{
			createRegKeys = true;
			secondChar = L'\0';
		}
		// intentional fall through for 'f'
		default:
		{
			PCWSTR pPathArg = *(++ppRemainingArgs);
			size_t pathLen = wcslen(pPathArg);
			WCHAR firstPathChar = *pPathArg;
			if(firstPathChar == L'\'' || firstPathChar == L'"')
			{
				++pPathArg;
				pathLen -= 2;
			}
			std::wstring regPath(pPathArg, pPathArg + pathLen);
			if(pathLen < 5)
			{
				std::wostringstream message;
				message << L"Given registry path \"" << regPath << L"\" is too short";
				DisplayError(message.str());
				exit(1);
			}
			HKEY rootKey = DetermineRootKey(regPath);
			switch(secondChar)
			{
				// this was just -r
				case L'\0':
				{
					for(int i = 0; i < ARRAYSIZE(args.registry); ++i)
					{
						args.registry[i].rootKey = rootKey;
						args.registry[i].regPath = createRegKeys ? regPath + g_pRegStems[i] : regPath;
					}
				}
				break;
				case L'c':
				{
					WCHAR thirdChar = towlower(*(pArgIter++));
					if(thirdChar == L'u') // current user
					{
						DWORD index = HandleToUlong(HKEY_CURRENT_USER) & ~HandleToUlong(HKEY_CLASSES_ROOT);
						args.registry[index].rootKey = rootKey;
						args.registry[index].regPath = regPath;
					}
					else if(thirdChar == L'r') // classes root
					{
						DWORD index = HandleToUlong(HKEY_CLASSES_ROOT) & ~HandleToUlong(HKEY_CLASSES_ROOT);
						ASSERT(index == 0);
						args.registry[index].rootKey = rootKey;
						args.registry[index].regPath = regPath;
					}
					else
					{
						goto unknownOpt;
					}
				}
				break;
				case L'u':
				{
					DWORD index = HandleToUlong(HKEY_USERS) & ~HandleToUlong(HKEY_CLASSES_ROOT);
					args.registry[index].rootKey = rootKey;
					args.registry[index].regPath = regPath;
				}
				break;
				case L'l':
				{
					DWORD index = HandleToUlong(HKEY_LOCAL_MACHINE) & ~HandleToUlong(HKEY_CLASSES_ROOT);
					args.registry[index].rootKey = rootKey;
					args.registry[index].regPath = regPath;
				}
				break;
				default:
				{
		unknownOpt:
					std::string convertedArg(pArg - 2, pArgIter + 1);
					DisplayStatus("Unknown registry option: " + convertedArg);
				}
			}
		}
	}
}

void SetupInheritedEnvironmentVariables(const CmdLineArgs& args, HANDLE hObjDir, WCHAR curDirDrive)
{
	std::wostringstream converter;
	converter << hObjDir;
	SetEnvironmentVariable(g_devMapDirVar, converter.str().c_str());
	DWORD i = 0;
	for(; i < ARRAYSIZE(args.registry); ++i)
	{
		if(args.registry[i].rootKey)
		{
			converter.str(L"");
			converter << args.registry[i].rootKey;
			SetEnvironmentVariable(g_regEnvKeys[i], converter.str().c_str());
		}
	}
	if(args.inheritRegJails)
	{
		SetEnvironmentVariable(g_regEnvKeys[i], L"1");
	}
	if(curDirDrive & 0x8000)
	{
		curDirDrive &= ~0x8000;
		WCHAR drive[4] = {curDirDrive, L':', L'\\', 0};
		SetEnvironmentVariable(g_curDirVar, drive);
	}
}

// at this point we're the native version for this platform
// the problem is that in order to load ChrootHelp.dll
// in the target process, we need to know where LdrLoadDll 
// in ntdll is for the architecture of hProcess. 
//
// if we're the 32-bit version, then we don't need to do anything
// since there'll only be 32-bit processes.
// On x64 we can have x86 or x64 so we weed to know if hProcess is a wow process.
// If so, we run the 32-bit helper process, otherwise the x64 process
BOOL LoadRegRedirectorInProcess(HANDLE hProcess, HANDLE hThread)
{
	std::wstring exeDir;
	GetCurrentExeFolder(exeDir);
#ifdef _WIN64
	BOOL isWow = FALSE;
	IsWow64Process(hProcess, &isWow);
	exeDir += isWow ? L"HelperProcess.exe" : L"HelperProcess64.exe";
#else
	exeDir += L"HelperProcess.exe";
#endif
	std::wostringstream converter;
	converter << std::hex << hProcess;
	std::wstring processHandleStr(converter.str());
	converter.str(L"");
	converter << std::hex << hThread;
	std::wstring threadHandleStr(converter.str());
	PCWSTR pArgv[] = {processHandleStr.c_str(), threadHandleStr.c_str(), NULL};
	intptr_t ret = _wspawnv(_P_WAIT, exeDir.c_str(), pArgv);
	DBG_TEXT("'%ws' returned %Ix", exeDir.c_str(), ret);
	return (ret & 0x80000000) == 0;
}

BOOL CreateRegistryKeys(RegistryLocation regInfo[4], bool persistKeys)
{
	C_ASSERT((sizeof(RegistryLocation) * 4) == sizeof(CmdLineArgs().registry));
	HKEY createdKeys[4];
	HKEY hNewKey = NULL;
	LSTATUS stat;
	LONG regOpt = (persistKeys ? REG_OPTION_NON_VOLATILE : REG_OPTION_VOLATILE);
	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
	for(UINT i = 0; i < ARRAYSIZE(CmdLineArgs().registry); ++i)
	{
		if(regInfo[i].rootKey)
		{
			ULONG disp;
			if((stat = RegCreateKeyEx(
				regInfo[i].rootKey,
				regInfo[i].regPath.c_str(),
				0,
				NULL,
				regOpt,
				KEY_ALL_ACCESS,
				&sa,
				&hNewKey, 
				&disp
			)) == 0)
			{
				createdKeys[i] = hNewKey;
				regInfo[i].rootKey = hNewKey;
			}
			else
			{
				std::for_each(createdKeys, createdKeys + i, &CloseHandle);
				SetLastError(stat);
				return FALSE;
			}
		}
	}
	return TRUE;
}
