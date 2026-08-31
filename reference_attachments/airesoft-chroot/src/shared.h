#ifndef CHROOT_SHARED_H
#define CHROOT_SHARED_H

#pragma once

struct SharedMemoryHeader
{
	DWORD numArgs;
	DWORD argsOffset;
	DWORD userOffset;
	DWORD passOffset;
	DWORD passLen;
	DWORD directoryOffset;
};

#endif
