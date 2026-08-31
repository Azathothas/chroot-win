#ifndef CHROOT_MESSAGES_H
#define CHROOT_MESSAGES_H

#pragma once

#include <sstream>

void DisplayError(const std::string& str);
void DisplayError(const std::wstring& str);
void DisplayStatus(const std::wstring& str);
void DisplayStatus(const std::string& str);
std::string GetModuleMessageA(HMODULE hMod, DWORD messageId);
std::wstring GetModuleMessageW(HMODULE hMod, DWORD messageId);
void DisplayLastError(const char* pString);
void PrintHelp();

template<class ErrType>
std::string GetErrorMessage(ErrType err)
{
	HMODULE hMod = NULL;
	// this is probably an NTSTATUS
	if(err & 0x80000000)
	{
		hMod = GetModuleHandle(L"ntdll.dll");
	}
	// make sure we're not breaking anything
	C_ASSERT(sizeof(NTSTATUS) == sizeof(DWORD));
	return GetModuleMessageA(hMod, static_cast<DWORD>(err));
}

template<class ErrType>
std::wstring GetErrorMessageW(ErrType err)
{
	HMODULE hMod = NULL;
	// this is probably an NTSTATUS
	if(err & 0x80000000)
	{
		hMod = GetModuleHandle(L"ntdll.dll");
	}
	// make sure we're not breaking anything
	C_ASSERT(sizeof(NTSTATUS) == sizeof(DWORD));
	return GetModuleMessageW(hMod, static_cast<DWORD>(err));
}

template<class Type>
void DisplayError(const char* pString, Type err)
{
	std::ostringstream stream;
	stream << pString << " - Error: " << GetErrorMessage(err);
	DisplayError(stream.str());
}

template<class Type>
void DisplayError(const wchar_t* pString, Type err)
{
	std::wostringstream stream;
	stream << pString << L" - Error: " << GetErrorMessageW(err);
	DisplayError(stream.str());
}

#endif
