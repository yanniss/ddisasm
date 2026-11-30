#ifndef SRC_GTIRB_DECODER_TARGET_MACHOX64LOADER_H_
#define SRC_GTIRB_DECODER_TARGET_MACHOX64LOADER_H_

#include "../CompositeLoader.h"
#include "../arch/X64Loader.h"
#include "../core/DataLoader.h"
#include "../core/ModuleLoader.h"
#include "../core/SectionLoader.h"
#include "../format/MachoLoader.h"

CompositeLoader MachoX64Loader()
{
    CompositeLoader Loader("souffle_disasm_x86_64");
    Loader.add(ModuleLoader);
    Loader.add(SectionLoader);
    Loader.add<X64Loader>();
    Loader.add<DataLoader>(DataLoader::Pointer::QWORD);
    Loader.add(MachoSymbolLoader);
    return Loader;
};

#endif // SRC_GTIRB_DECODER_TARGET_MACHOX64LOADER_H_
