#ifndef CHROOT_UNPACK_H
#define CHROOT_UNPACK_H

#pragma once

int Run64BitVersion(int argc, wchar_t** argv);
void GetCurrentExeFolder(std::wstring& exeFolder);
std::wstring ExpandEnvString(LPCWSTR pStr);

#endif
