#ifndef SRC_GTIRB_DECODER_TARGET_MACHO64LOADER_H_
#define SRC_GTIRB_DECODER_TARGET_MACHO64LOADER_H_

#include "../CompositeLoader.h"
#include "../arch/Arm64Loader.h"
#include "../core/DataLoader.h"
#include "../core/ModuleLoader.h"
#include "../core/SectionLoader.h"
#include "../format/MachoLoader.h"

CompositeLoader MachoArm64Loader()
{
    CompositeLoader Loader("souffle_disasm_arm64");
    Loader.add(ModuleLoader);
    Loader.add(SectionLoader);
    Loader.add<Arm64Loader>();
    Loader.add<DataLoader>(DataLoader::Pointer::QWORD);
    Loader.add(MachoSymbolLoader);
    return Loader;
};

#endif // SRC_GTIRB_DECODER_TARGET_MACHO64LOADER_H_
