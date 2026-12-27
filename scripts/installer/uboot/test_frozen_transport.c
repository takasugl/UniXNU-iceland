// SPDX-License-Identifier: BSD-2-Clause-Patent
// Use the actual DarwinBoot parser with host definitions of its EFI types.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define STATIC static inline
#define CONST const
#define VOID void
#define TRUE true
#define FALSE false
#define SIZE_256MB (256u<<20)
#define EFI_PAGE_SIZE 4096
#define CompareMem memcmp
#define CopyMem memcpy
typedef bool BOOLEAN;
typedef size_t UINTN;
typedef uint8_t UINT8;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
static UINT32 ReadUnaligned32(const UINT32 *p) { UINT32 n; memcpy(&n,p,sizeof(n)); return n; }
static UINT64 ReadUnaligned64(const UINT64 *p) { UINT64 n; memcpy(&n,p,sizeof(n)); return n; }
#include "PackedRamdisk.h"

bool test_keep_packed(const void *input, size_t size, size_t logical)
{
    size_t expanded = 0;
    bool packed = false;
    (void)CopyRamdisk;
    return RamdiskLayout(input,size,&expanded,&packed) && packed && expanded == logical;
}
