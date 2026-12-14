# IOKit Dispatch Analysis — macOS 27 / iOS 27

## Key Finding: Classic externalMethod Dispatch is Dead

Both IOSurfaceRootUserClient and AppleJPEGDriver reject ALL selectors (0-63) 
through IOConnectCallMethod, IOConnectCallScalarMethod, and IOConnectCallStructMethod.

Every combination tested returns kIOReturnBadArgument (0xe00002c2) or 
kIOReturnUnsupported (0xe00002bc).

## What Was Tested

### IOSurfaceRootUserClient (Type 0)
- 64 selectors × 8 input configurations (0-4 scalar inputs, 0/4096 struct inputs)
- 64 selectors × 3 API variants (Method, Scalar, Struct)
- ALL returned error

### AppleJPEGDriver (Types 0-5, all open successfully)
- 20 selectors × 5 scalar counts (0-4) × 6 types
- 20 selectors × 4 struct sizes (4-64 bytes) × 6 types  
- ALL returned error

## Implications

macOS 27 has migrated IOSurface and AppleJPEGDriver to IOUserClient2022 
structured dispatch, which uses a different mechanism than the classic 
externalMethod table.

The vulnerable code (32-bit MUL at 0xfffffe0009852f50 etc.) is still present 
in the kernelcache, but the path to reach it goes through:
1. IOSurface framework's internal mach port messaging
2. Serialized binary dictionary format (not raw scalar/struct args)
3. IOUserClient2022 dispatch (not classic externalMethod)

## What Works

- IOSurfaceCreate() — creates surfaces with arbitrary properties including
  overflow-triggering tile dimensions
- AppleJPEGDriver types 0-5 — all open from userspace
- CVPixelBufferCreateWithIOSurface — creates pixel buffers backed by overflow surfaces
- IOSurfaceCreateMachPort — creates mach ports for surface sharing

## Next Steps

1. Reverse the IOSurface framework binary to understand the new dispatch mechanism
2. Trace how hardware JPEG decode requests reach AppleJPEGDriver's kernel code
3. Determine if the tile dimension overflow is reachable through the new dispatch path

## Mystery IOSurface Function (0xfffffe000b013d04)

- 2200 bytes, 550 instructions
- Two unchecked 32-bit MULs at +0x1b0 and +0x1c0
- Zero BL callers within IOSurface
- Zero pointer references in entire kernelcache
- Likely dead code or unreachable — deprioritized

## Sel 32 (get_graphics_comm_page_address)

- Mangled symbol found: "graphics_comm_page_addressEPS_PvP25IOExternalMethodArguments"
- Confirms it's an external method handler
- BUT: unreachable via standard IOConnectCallMethod (see above)
- Would need to be invoked through IOUserClient2022 or mach messaging
