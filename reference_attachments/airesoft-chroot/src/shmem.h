#ifndef SHMEM_H
#define SHMEM_H

#pragma once

struct SharedMemory
{
	WinType<> hMem;
	WinType<LPCVOID> pMem;
};

struct CmdLineArgs;
BOOL CreateAndMapSharedMemory(const CmdLineArgs& args, SharedMemory& shMem);

#endif
