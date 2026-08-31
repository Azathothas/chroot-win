---------
Supported OS's
---------
I've run this on computers ranging from XP SP3 to the 10 technical preview (Build 9860). It may work on a XP SP0 but I haven't checked it. It certainly won't work on any Windows 2000.

---------
Program Usage
---------
Runs processes with a specified directory as their filesystem
Usage: chroot rootDir [options] program args
Where [options] can be none, one, or more of these:
-h            Shows this help
-v            Shows the version banner
-a            Run 'program' as an anonymous user
-u <userName> Run 'program' as existing user <userName>
-f <letters>  Allow 'program' to access the drives identified in <letters>
-r <path>     Redirect all registry accesses of 'program' to <path>
-rf <path>    Redirect all registry accesses of 'program' to <path>\\subkey
-rl <path>    Redirect only HKEY_LOCAL_MACHINE of 'program' to <path>
-rcu <path>   Redirect only HKEY_CURRENT_USER of 'program' to <path>
-rcr <path>   Redirect only HKEY_CLASSES_ROOT of 'program' to <path>
-ru <path>    Redirect only HKEY_USERS of 'program' to <path>
-rn           Stops registry redirection from being inherited by 'program's
              descendents
-rp           Persist created registry keys across reboots

Note -a and -u cannot both be defined. If neither is defined
'program' will be run as the user running chroot

<letters> should be a collection of drive letters
e.g. to allow 'program' to access drives C: and D: as normal
the format of the option would be -f cd

In registry redirection:
-r <path> makes all registry accesses go to <path>. -rf on the other hand is
equivalent to -rlm <path>\\Machine, -rcu <path>\\CurrentUser,
-rcr <path>\\Root and -ru <path>\\Users
When the -rf option is specified, keys for the 4 branches (Machine, Users,
ClassesRoot and CurrentUser) are created automatically under the specified
path. By default these keys exist only until you reboot the computer.
To make them persistent across reboots, use the -rp flag
Valid registry path prefixes are HKLM for Local Machine, HKU for Users
HKCU for Current_User and HKCR for Classes_Root. Example registry options:
-r HKLM\\Software\\Jail
-rcu HKCU\CurrentUserRoot
-rcr HKCR\\SecondaryRoot

'rootDir' and 'program' can contain environment variables.

---------
Limitations of the chroot environment
---------

Since any process can chroot any other it has access to without any special privileges, there's no ultimate guarantee that a rooted process will stay rooted. While that is true, it is by no means a common occurance.

Unlike the Windows default of un-chrooting children of rooted processes, Chroot 2.0 now ensures that children don't break free. This is a change from version 1 which left children to their own devices.

A third limitation is that, unlike Linux, you can't use this tool to create a second 'version' of Windows in the new root directory. This is due the effects of both a) KnownDLL loading, which overrides the jail b) the volatile, numbered nature by which system calls are made.

Because of the way processes start under Windows, it is impossible to redirect all registry accesses until after a certain point. This applies mainly to OS components such as ntdll and kernel32 but extends to the DllMain's (startup code) of all statically linked dlls. Any accesses made after this (including usage of keys opened before) are trapped.

Without the correct entries in the new location, redirecting HKEY_LOCAL_MACHINE will lead to failures in some API's which use the registry to find dll paths, this is mainly a problem for tools that work with DACL's using the advapi32 security API.

---------
The rooted program won't run
---------

Like Linux, you may need a minimal reproduction of some system dlls not covered under the KnownDlls banner (these are found in the registry at HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager
\KnownDlls) in %rootDir%\Windows\system32\ in order for some programs (e.g. cmd.exe) to properly execute.