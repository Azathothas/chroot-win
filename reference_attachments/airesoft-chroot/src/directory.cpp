#include "stdafx.h"
#include "directory.h"
#include <vector>
#include <algorithm>
#include "undeclared.h"
#include "messages.h"
#include "unpack.h"
#include <aclapi.h>

#define g_objectDirPrefix L"\\BaseNamedObjects\\ChrootDir"

static HANDLE PointDriveAtDir(HANDLE hRootDir, PUNICODE_STRING pDir, DWORD index)
{
	ASSERT(index < 26);
	WCHAR driveRoot[] = {static_cast<WCHAR>(L'A' + index), L':'};
	UNICODE_STRING driveString = {sizeof(driveRoot), sizeof(driveRoot), driveRoot};
	OBJECT_ATTRIBUTES oa;
	// we set OBJ_INHERIT here so the handle count of these symlinks will increase
	// when (or indeed, if) we create the child process. We can then close
	// our bunch of handles and let the lifetime of the child
	// govern the lifetime of the symlinks. It also means we don't have
	// to stick around doing a WaitForSingleObject on the launched process
	// just to cleanup when it exits.
	InitializeObjectAttributes(&oa, &driveString, OBJ_CASE_INSENSITIVE | OBJ_INHERIT, hRootDir, NULL);
	HANDLE hLink = NULL;
	NTSTATUS stat = NtCreateSymbolicLinkObject(&hLink, 0, &oa, pDir);
	BOOL ret = NT_SUCCESS(stat);
	if(!ret)
	{
		// note to Microsoft, this doesn't actually set the
		// the last NTSTATUS value, just the last win32 error
		// for everybody else, yep there's a field for each in the TEB
		RtlSetLastWin32ErrorAndNtStatusFromNtStatus(stat);
	}
	return hLink;
}

static BOOL PointDrivesAtDir(HANDLE hRootDir, DWORD drivesToKeep, PUNICODE_STRING pDir, std::vector<HANDLE>& createdSymlinks)
{
	// ensure we don't get fed with a dos path
	// nothing can find anything when that happens
	ASSERT(wmemchr(pDir->Buffer, L':', pDir->Length / sizeof(WCHAR)) == NULL);
	DWORD driveBitmap = GetLogicalDrives();
	DWORD index = 0;
	while(BitScanForward(&index, driveBitmap))
	{
		ASSERT(index < 26);
		if(!BitTest(reinterpret_cast<LONG*>(&drivesToKeep), index))
		{
			HANDLE hLink = PointDriveAtDir(hRootDir, pDir, index);
			if(!hLink)
			{
				ERROR_TEXT("Failed to redirect drive %c: - %lu", 'A' + index, GetLastError());
				return FALSE;
			}
			createdSymlinks.push_back(hLink);
		}
		driveBitmap ^= (1 << index);
	}
	return TRUE;
}

static void TranslateDosPathToDevicePath(std::wstring& dosPath)
{
	ASSERT(!dosPath.empty());
	ASSERT(RtlDetermineDosPathNameType_U(dosPath.c_str()) == RtlPathTypeDriveAbsolute);
	WCHAR driveLetter[] = {dosPath[0], dosPath[1], 0};
	WCHAR devicePath[MAX_PATH] = {0};
	QueryDosDevice(driveLetter, devicePath, ARRAYSIZE(devicePath));
	// replace the drive letter and the colon with the device path
	dosPath.replace(0, 2, devicePath);
}

//static void CreateEveryoneReadSD(std::vector<BYTE>& newSd)
static void SetEveryoneReadSD(HANDLE hObject)
{
	DWORD sizeReq = 0;
	CreateWellKnownSid(WinWorldSid, NULL, NULL, &sizeReq);
	std::vector<BYTE> everyoneSid(sizeReq, 0);
	if(!CreateWellKnownSid(WinWorldSid, NULL, &everyoneSid[0], &sizeReq))
	{
		return;
	}
	sizeReq = 0;
	CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, NULL, &sizeReq);
	std::vector<BYTE> adminSid(sizeReq, 0);
	if(!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, &adminSid[0], &sizeReq))
	{
		return;
	}
	// the default dacl has a system entry, so we'll have that as well
	sizeReq = 0;
	CreateWellKnownSid(WinLocalSystemSid, NULL, NULL, &sizeReq);
	std::vector<BYTE> systemSid(sizeReq, 0);
	if(!CreateWellKnownSid(WinLocalSystemSid, NULL, &systemSid[0], &sizeReq))
	{
		return;
	}
	TRUSTEE admin = {NULL, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, (PTSTR)&adminSid[0]};
	TRUSTEE everyone = {NULL, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, (PTSTR)&everyoneSid[0]};
	TRUSTEE system = {NULL, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_USER, (PTSTR)&systemSid[0]};
	const DWORD adminPerms = DIRECTORY_ALL_ACCESS;
	const DWORD everyonePerms = DIRECTORY_QUERY | DIRECTORY_TRAVERSE | STANDARD_RIGHTS_READ;
	EXPLICIT_ACCESS perms[] = {
		{adminPerms, SET_ACCESS, OBJECT_INHERIT_ACE, admin},
		{everyonePerms, SET_ACCESS, OBJECT_INHERIT_ACE, everyone},
		{adminPerms, SET_ACCESS, OBJECT_INHERIT_ACE, system}
	};
	PACL pAcl = NULL;
	if(SetEntriesInAcl(ARRAYSIZE(perms), perms, NULL, &pAcl) != ERROR_SUCCESS)
	{
		return;
	}
	SetSecurityInfo(
		hObject,
		SE_KERNEL_OBJECT, 
		DACL_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
		NULL,
		admin.ptstrName,
		pAcl,
		NULL
	);
	/*SECURITY_DESCRIPTOR sd;
	InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
	SetSecurityDescriptorDacl(&sd, TRUE, pAcl, FALSE);
	SetSecurityDescriptorGroup(&sd, admin.ptstrName, FALSE);
	DWORD len = 0;
	MakeSelfRelativeSD(&sd, NULL, &len);
	newSd.resize(len);
	MakeSelfRelativeSD(&sd, (PSECURITY_DESCRIPTOR)&newSd[0], &len);*/
	LocalFree(pAcl);
}

HANDLE CreateChrootSymlink(HANDLE hDir, const std::wstring& target)
{
	size_t targetLen = target.length() * sizeof(target[0]);
	ASSERT(targetLen <= MAXWORD);
	UNICODE_STRING targetStr = {
		static_cast<USHORT>(targetLen),
		static_cast<USHORT>(targetLen),
		const_cast<PWSTR>(target.c_str()) // this won't be modified
	};

	static const WCHAR chrootLink[] = L"\\??\\Chroot:";
	// don't count the null
	static const USHORT chrootLinkBytes = sizeof(chrootLink) - sizeof(*chrootLink);
	UNICODE_STRING newPath = {chrootLinkBytes, chrootLinkBytes, const_cast<PWSTR>(chrootLink)};
	OBJECT_ATTRIBUTES oa = {sizeof(oa), 0};
	oa.ObjectName = &newPath;
	oa.RootDirectory = NULL;
	oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_INHERIT;
	HANDLE hLink = NULL;
	// first time around we create a global symlink that'll exist until the helperprocess returns
	// we do this because helperprocess accesses the dll under the Chroot:\\ path, since it can also run as a jailed process too
	//
	// second time round, we create the symlink in our jailed object directory, this one needs to be inherited
	// since it must live as long as every child process that's jailed
	for(int i = 0; i < 2; ++i)
	{
		NTSTATUS stat;
		if(!NT_SUCCESS(stat = NtCreateSymbolicLinkObject(&hLink, STANDARD_RIGHTS_READ, &oa, &targetStr)))
		{
			// a program from a previous chroting session is still running, 
			// don't fail, since the global symlink is probably pointing at the desired directory
			if((stat == STATUS_OBJECT_NAME_COLLISION) && (i == 0))
			{
				goto fixupForSecondPass;
			}
			DBG_TEXT("Failed to create chroot symlink, err = %#x", stat);
			DisplayStatus("Registry redirection disabled because chroot symlink creation failed");
			break;
		}
		else if(i == 0)
		{
fixupForSecondPass:
			oa.RootDirectory = hDir;
			// under the jail dir we don't need the \??\ prefix, since it'll fail
			newPath.Buffer += 4;
			newPath.Length -= (4 * sizeof(*chrootLink));
			newPath.MaximumLength -= (4 * sizeof(*chrootLink));
		}
	}
	return hLink;
}

HANDLE CreateObjectDirectory(std::wstring& jailDir, DWORD drivesToKeep, std::vector<HANDLE>& driveSymlinks)
{
	// create a uniquely named object directly, you can view these with WinObj (google it)
	WCHAR dirName[ARRAYSIZE(g_objectDirPrefix) + std::numeric_limits<DWORD>::digits10 + 1];
	size_t dirNameChars = ARRAYSIZE(dirName);
	size_t remaining = 0;
	DWORD currentPid = GetCurrentProcessId();
	HRESULT hr = StringCchPrintfExW(dirName, dirNameChars, NULL, &remaining, 0, g_objectDirPrefix L"%lu", currentPid);
	ASSERT(SUCCEEDED(hr));

	// create the directory
	USHORT stringBytes = static_cast<USHORT>((dirNameChars - remaining) * sizeof(WCHAR));
	UNICODE_STRING objectDir = {stringBytes, stringBytes, dirName};
	OBJECT_ATTRIBUTES oa;
	
	InitializeObjectAttributes(&oa, &objectDir, OBJ_CASE_INSENSITIVE | OBJ_INHERIT, NULL, NULL);
	WinType<> hDir(NULL, &CloseHandle);
	NTSTATUS stat = NtCreateDirectoryObject(&hDir, DIRECTORY_ALL_ACCESS, &oa);
	if(!NT_SUCCESS(stat))
	{
		DisplayError("Failed to create object directory", stat);
		return NULL;
	}

	TranslateDosPathToDevicePath(jailDir);
	std::wstring exePath;
	GetCurrentExeFolder(exePath);
	// now we create a symlink from \\.\Chroot: to the current directory
	// without this or some other way to access the current dir from the spawned 
	// processes, they won't be able to find the registry redirect dll while jailed
	// the symlink lets us use \\.\Chroot:\ChrootHelp.dll to load the dll
	// while opening up the smallest possible chink out of the jail
	std::wstring::size_type lastSlash = exePath.find_last_of(L"\\/");
	exePath.erase(lastSlash);
	TranslateDosPathToDevicePath(exePath);
	//exePath.insert(0, L"\\??");

	HANDLE hSymlink = CreateChrootSymlink(*hDir, exePath);
	if(hSymlink)
	{
		driveSymlinks.push_back(hSymlink);
	}

	// don't need to nul a counted unicode_string
	stringBytes = static_cast<USHORT>(jailDir.length() * sizeof(WCHAR));
	UNICODE_STRING jailString = {stringBytes, stringBytes, &jailDir[0]};
	if(!PointDrivesAtDir(*hDir, drivesToKeep, &jailString, driveSymlinks))
	{
		DisplayError("Failed to create object directory", stat);
		std::for_each(driveSymlinks.begin(), driveSymlinks.end(), &CloseHandle);
		driveSymlinks.clear();
		return NULL;
	}
	// make it so that nobody but admins and system can change the things inside
	// by default anyone can add anything. which makes accessing the outside not that difficult
	SetEveryoneReadSD(*hDir);
	return hDir.Release();
}

void DuplicateHandleToChildAndClose(HANDLE hTargetProcess, HANDLE hHandle)
{
	HANDLE hCurProc = GetCurrentProcess();
	HANDLE hTarget = NULL;
	// The handle is set to inherit so any child processes
	// will keep the symlinks extant until they exit
	if(!DuplicateHandle(hCurProc, hHandle, hTargetProcess, &hTarget, READ_CONTROL, TRUE, DUPLICATE_CLOSE_SOURCE))
	{
		DBG_TEXT("Couldn't copy symlink handle to child - %lu", GetLastError());
	}
}

BOOL IsDriveAccessible(DWORD driveNum)
{
	ASSERT(driveNum < 26);
	WCHAR rootString[] = {L'A' + driveNum, L':', L'\\', 0};
	DWORD attrs = GetFileAttributes(rootString);
	return (attrs != INVALID_FILE_ATTRIBUTES);
}

// this finds a drive that we can use as the initial current directory of the process
// The idea is to find a drive that a) is valid as a current directory 
// and b) has been jailed (since starting the app outside of the jail is daft)
// This is more of a problem than it should be since CreateProcess accesses the potential
// current directory as us (i.e. not under the jail), so if D: is a cd drive that we've jailed
// and there's no cd in it, it will check out as non-existant when createprocess checks the path
// and will fail since it thinks we've been stupid
WCHAR FindARootedDriveLetter(DWORD drivesToKeep)
{
	DWORD driveBitmap = GetLogicalDrives(), driveBitmapCopy = driveBitmap;
	DWORD index = 0;
	// find a valid drive
	while(BitScanForward(&index, driveBitmap))
	{
		ASSERT(index < 26);
		// see if its jailed
		if(!BitTest(reinterpret_cast<LONG*>(&drivesToKeep), index))
		{
			// it is, check to see if its accessible. 
			// For instance, if it's a CD drive with no media inserted
			// these are invalid to set as a current directory
			BOOL avail = IsDriveAccessible(index);
			avail = !avail;
			return static_cast<WCHAR>(L'A' + index) | (avail << 15);
		}
		driveBitmap ^= (1 << index);
	}
	BitScanForward(&index, driveBitmapCopy);
	// user wanted to keep all drives (what was the point of chrooting?)
	// or the only ones jailed were invalid (cd drives with no media for example)
	// so use the first available drive
	std::ostringstream message;
	message << "No jailed drives found, process will start in non-jailed '"
		<< ('A' + index) << ":\\ directory";
	DisplayStatus(message.str());
	return static_cast<WCHAR>(L'A' + index);
}
