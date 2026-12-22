// C entry points for fdcx-pool: FDCXHash in light mode (72 MB cache, built once), exactly as the node's
// CBlockHeader::GetPoWHash() calls it (src/primitives/block.cpp of fdcx-core 7c60184).
#include "fdcxhash.h"
#include <cstddef>
#include <cstdint>

extern "C" int kobold_fdcx_init()
{
    return FDCXHash::get_context(false) != nullptr ? 0 : -1;
}

extern "C" void kobold_fdcx_hash(const uint8_t* input, size_t len, uint8_t* out32)
{
    static FDCXHash::fdcxhash_context* const ctx = FDCXHash::get_context(false);
    FDCXHash::hash(out32, ctx, input, len);
}
