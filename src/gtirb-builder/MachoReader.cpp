#include "MachoReader.h"

#include <LIEF/MachO/enums.h>


MachoReader::MachoReader(std::string Path, std::string Name, std::shared_ptr<gtirb::Context> Context,
                   gtirb::IR *IR, std::shared_ptr<LIEF::Binary> Binary)
    : GtirbBuilder(Path, Name, Context, IR, Binary)
{
    Macho = std::dynamic_pointer_cast<LIEF::MachO::Binary>(Binary);
    assert(Macho && "Expected MACHO");
};

// TODO: see if I'd have anything unsupported
// void MachoReader::build()
// {

//     return GtirbBuilder::build();
// }


void MachoReader::initModule()
{
    gtirb::Addr ImageBase = gtirb::Addr(Macho.imagebase());
    Module->setPreferredAddr(ImageBase);
    Module->setFileFormat(gtirb::FileFormat::MACHO);
    GtirbBuilder::initModule();
}

void MachoReader::buildSections()
{
    printf("buildSections!!!\n");
}

void MachoReader::buildSymbols()
{
    printf("buildSymbols!!!\n");
}

void MachoReader::addEntryBlock()
{
    printf("addEntryBlocks!!!\n");
}

void MachoReader::addAuxData()
{
    printf("addAuxData!!!\n");
}
