#ifndef CHROOT_DIRECTORY_H
#define CHROOT_DIRECTORY_H

#pragma once

#include <vector>

HANDLE CreateObjectDirectory(std::wstring& jailDir, DWORD drivesToKeep, std::vector<HANDLE>& driveSymlinks);
void DuplicateHandleToChildAndClose(HANDLE hProcess, HANDLE hHandle);
WCHAR FindARootedDriveLetter(DWORD drivesToKeep);

#endif
