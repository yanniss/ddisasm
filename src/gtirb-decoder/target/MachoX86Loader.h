#ifndef SRC_GTIRB_DECODER_TARGET_MACHOX86LOADER_H_
#define SRC_GTIRB_DECODER_TARGET_MACHOX86LOADER_H_

#include "../CompositeLoader.h"
#include "../arch/X86Loader.h"
#include "../core/DataLoader.h"
#include "../core/ModuleLoader.h"
#include "../core/SectionLoader.h"
#include "../format/MachoLoader.h"

CompositeLoader MachoX86Loader()
{
    CompositeLoader Loader("souffle_disasm_x86_32");
    Loader.add(ModuleLoader);
    Loader.add(SectionLoader);
    Loader.add<X86Loader>();
    Loader.add<DataLoader>(DataLoader::Pointer::DWORD);
    Loader.add(MachoSymbolLoader);
    return Loader;
};

#endif // SRC_GTIRB_DECODER_TARGET_MACHOX86LOADER_H_
