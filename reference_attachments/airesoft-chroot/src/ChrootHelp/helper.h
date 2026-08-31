#ifndef CHROOT_DLL_HELPER_H
#define CHROOT_DLL_HELPER_H

#pragma once

#ifdef BUILDING_CHROOT_HELPER_DLL
#define HELPER_API(type) __declspec(dllexport) type WINAPI
#else
#define HELPER_API(type) __declspec(dllimport) type WINAPI
#endif

HELPER_API(DWORD) InitializeProcess(PVOID);

static const PCWSTR g_regEnvKeys[] = {
	L"HKCR_KEY",
	L"HKCU_KEY", 
	L"HKLM_KEY", 
	L"HKU_KEY",
	L"HKEY_INHERIT_KEYS" // must always be last
};

static const PCWSTR g_devMapDirVar = L"DEVICE_MAP_DIR";
static const PCWSTR g_curDirVar = L"SET_CURRENT_DIR";

#endif
