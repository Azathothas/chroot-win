#include "stdafx.h"
#include "messages.h"
#include <sstream>
#include <iostream>

static void DisplayText(WORD colour, const std::string& str)
{
	HANDLE hStd = GetStdHandle(STD_ERROR_HANDLE);
	BOOL conAttributesChanged = FALSE;
	CONSOLE_SCREEN_BUFFER_INFO csbi = {0};
	if(GetConsoleScreenBufferInfo(hStd, &csbi))
	{
		conAttributesChanged = SetConsoleTextAttribute(hStd, colour);
	}
	DWORD written = 0;
	WriteConsoleA(hStd, str.c_str(), static_cast<DWORD>(str.length()), &written, NULL);
	if(conAttributesChanged)
	{
		SetConsoleTextAttribute(hStd, csbi.wAttributes);
	}
}

static void DisplayText(WORD colour, const std::wstring& str)
{
	HANDLE hStd = GetStdHandle(STD_ERROR_HANDLE);
	BOOL conAttributesChanged = FALSE;
	CONSOLE_SCREEN_BUFFER_INFO csbi = {0};
	if(GetConsoleScreenBufferInfo(hStd, &csbi))
	{
		conAttributesChanged = SetConsoleTextAttribute(hStd, colour);
	}
	DWORD written = 0;
	WriteConsoleW(hStd, str.c_str(), static_cast<DWORD>(str.length()), &written, NULL);
	if(conAttributesChanged)
	{
		SetConsoleTextAttribute(hStd, csbi.wAttributes);
	}
}

void DisplayError(const std::string& str)
{
	DisplayText(FOREGROUND_RED | FOREGROUND_INTENSITY, str);
}

void DisplayError(const std::wstring& str)
{
	DisplayText(FOREGROUND_RED | FOREGROUND_INTENSITY, str);
}

void DisplayStatus(const std::string& str)
{
	DisplayText(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY, str);
}

void DisplayStatus(const std::wstring& str)
{
	DisplayText(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY, str);
}

std::string GetModuleMessageA(HMODULE hMod, DWORD messageId)
{
	DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS;
	flags |= hMod ? FORMAT_MESSAGE_FROM_HMODULE : FORMAT_MESSAGE_FROM_SYSTEM;
	LPSTR error;
	std::string errorText;
	if(FormatMessageA(
			flags,
			hMod,
			messageId,
			MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
			reinterpret_cast<LPSTR>(&error),
			0,
			NULL
		)
	)
	{
		errorText = error;
		LocalFree(error);
	}
	return errorText;
}

std::wstring GetModuleMessageW(HMODULE hMod, DWORD messageId)
{
	DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS;
	flags |= hMod ? FORMAT_MESSAGE_FROM_HMODULE : FORMAT_MESSAGE_FROM_SYSTEM;
	LPWSTR error;
	std::wstring errorText;
	if(FormatMessageW(
			flags,
			hMod,
			messageId,
			MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
			reinterpret_cast<LPWSTR>(&error),
			0,
			NULL
		)
	)
	{
		errorText = error;
		LocalFree(error);
	}
	return errorText;
}

static std::string GetErrorMessage(DWORD err)
{
	HMODULE hMod = NULL;
	// this is probably an NTSTATUS
	if(err & 0x80000000)
	{
		hMod = GetModuleHandle(L"ntdll.dll");
	}
	return GetModuleMessageA(hMod, err);
}

static std::wstring GetErrorMessageW(DWORD err)
{
	HMODULE hMod = NULL;
	// this is probably an NTSTATUS
	if(err & 0x80000000)
	{
		hMod = GetModuleHandle(L"ntdll.dll");
	}
	return GetModuleMessageW(hMod, err);
}

void DisplayLastError(const char* pString)
{
	DisplayError(pString, GetLastError());
}

void DisplayLastError(const wchar_t* pString)
{
	DisplayError(pString, GetLastError());
}

void PrintHelp()
{
	const char* pUsage = 
	"Runs processes with a specified directory as their filesystem\n"
	"Usage: chroot rootDir [options] program args\n"
	"Where [options] can be none, one, or more of these:\n"
	"-h            Shows this help\n"
	"-v            Shows the version banner\n"
	"-a            Run 'program' as an anonymous user\n"
	"-u <userName> Run 'program' as existing user <userName>\n"
	"-f <letters>  Allow 'program' to access the drives identified in <letters>\n"
	"-r <path>     Redirect all registry accesses of 'program' to <path>\n"
	"-rf <path>    Redirect all registry accesses of 'program' to <path>\\subkey\n"
	"-rl <path>    Redirect only HKEY_LOCAL_MACHINE of 'program' to <path>\n"
	"-rcu <path>   Redirect only HKEY_CURRENT_USER of 'program' to <path>\n"
	"-ru <path>    Redirect only HKEY_USERS of 'program' to <path>\n"
	"-rn           Stops registry redirection from being inherited by 'program's\n"
	"              descendents\n"
	"-rp           Persist created registry keys across reboots\n"
	"\n"
	"Note -a and -u cannot both be defined. If neither is defined\n"
	"'program' will be run as the user running chroot\n"
	"\n"
	"<letters> should be a collection of drive letters\n"
	"e.g. to allow 'program' to access drives C: and D: as normal\n"
	"the format of the option would be -f cd\n"
	"\n"
	"In registry redirection:\n"
	"-r <path> makes all registry accesses go to <path>. -rf on the other hand is\n"
	"equivalent to -rlm <path>\\Machine, -rcu <path>\\CurrentUser,\n"
	"-rcr <path>\\Root and -ru <path>\\Users\n"
	"When the -rf option is specified, keys for the 4 branches (Machine, Users,\n"
	"ClassesRoot and CurrentUser) are created automatically under the specified\n"
	"path. By default these keys exist only until you reboot the computer.\n"
	"To make them persistent across reboots, use the -rp flag\n"
	"Valid registry path prefixes are HKLM for Local Machine, HKU for Users\n"
	"HKCU for Current_User and HKCR for Classes_Root. Example registry options:\n"
	"-r HKLM\\Software\\Jail\n"
	"-rcu HKCU\\NewCurrentUserRoot\n"
	"-rcr HKCR\\SecondaryRoot\n"
	"\n"
	"'rootDir' and 'program' can contain environment variables";
	std::cout << pUsage << std::endl;
}
