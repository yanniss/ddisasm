#ifndef SRC_GTIRB_DECODER_FORMAT_MACHOLOADER_H_
#define SRC_GTIRB_DECODER_FORMAT_MACHOLOADER_H_

#include <gtirb/gtirb.hpp>
#include <souffle/SouffleInterface.h>

#include "../../AuxDataSchema.h"
#include "../CompositeLoader.h"
#include "../Relations.h"

void MachoSymbolLoader(const gtirb::Module &Module, souffle::SouffleProgram &Program);

#endif // SRC_GTIRB_DECODER_FORMAT_MACHOLOADER_H_
