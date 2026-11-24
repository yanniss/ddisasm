#ifndef MACHO_GTIRB_BUILDER_H_
#define MACHO_GTIRB_BUILDER_H_

#include "./GtirbBuilder.h"

class MachoReader : public GtirbBuilder
{
public:
    MachoReader(std::string Path, std::string Name, std::shared_ptr<gtirb::Context> Context,
             gtirb::IR* IR, std::shared_ptr<LIEF::Binary> Binary);

    // i dont know if i need it yet.
    /* void build() override; */

protected:
    std::shared_ptr<LIEF::MachO::Binary> Macho;

    void initModule() override;
    void buildSections() override;
    void buildSymbols() override;
    void addEntryBlock() override;
    void addAuxData() override;

    // std::vector<auxdata::PeResource> resources();
    // std::vector<auxdata::PeImportEntry> importEntries();
    // std::vector<auxdata::PeExportEntry> exportEntries();
    // std::vector<auxdata::PeDataDirectory> dataDirectories();
    // std::vector<auxdata::PeDebugData> debugData();
};

#endif // MACHO_GTIRB_BUILDER_H_
