#ifndef CHROOT_REGISTRY_H
#define CHROOT_REGISTRY_H

void ParseRegistryCommandLineEntry(CmdLineArgs& args, PCWSTR pArg, PWSTR*& ppRemainingArgs);
void SetupInheritedEnvironmentVariables(const CmdLineArgs& args, HANDLE hObjDir, WCHAR curDirDrive);
BOOL LoadRegRedirectorInProcess(HANDLE hProcess, HANDLE hThread);
BOOL CreateRegistryKeys(RegistryLocation regInfo[4], bool persistKeys);

#endif
