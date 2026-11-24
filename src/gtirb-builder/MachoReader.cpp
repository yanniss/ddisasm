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
    gtirb::Addr ImageBase = gtirb::Addr(Macho->imagebase());
    Module->setPreferredAddr(ImageBase);
    Module->setFileFormat(gtirb::FileFormat::MACHO);
    GtirbBuilder::initModule();
}

void MachoReader::buildSections()
{
    std::map<gtirb::UUID, std::tuple<uint64_t, uint64_t>> SectionProperties;

    for(auto &Section : Macho->sections())
    {
        if(Section.size() == 0 || !Section.has_segment())
        {
            continue;
        }

        const LIEF::MachO::SegmentCommand *Segment = Section.segment();
        if(Segment->name() == "__PAGEZERO")
        {
            continue;
        }

        using VMProt = LIEF::MachO::SegmentCommand::VM_PROTECTIONS;
        uint32_t Prot = Segment->init_protection();

        bool Readable   = (Prot & static_cast<uint32_t>(VMProt::READ)) != 0;
        bool Writable   = (Prot & static_cast<uint32_t>(VMProt::WRITE)) != 0;
        bool Executable = (Prot & static_cast<uint32_t>(VMProt::EXECUTE)) != 0;
        bool Allocated  = Readable || Writable || Executable;

        if(!Allocated)
        {
            continue;
        }

        // S_ZEROFILL (0x1) and S_GB_ZEROFILL (0xc) are uninitialized (__bss / __common)
        using SecType = LIEF::MachO::Section::TYPE;
        bool Initialized = (Section.type() != SecType::ZEROFILL &&
                            Section.type() != SecType::GB_ZEROFILL);

        // Segment + Section name -> "__TEXT,__text"
        std::string FullName = Segment->name() + "," + Section.name();
        gtirb::Section *S = Module->addSection(*Context, FullName);

        // Add section flags to GTIRB Section
        S->addFlag(gtirb::SectionFlag::Loaded);
        if(Readable)
        {
            S->addFlag(gtirb::SectionFlag::Readable);
        }
        if(Executable)
        {
            S->addFlag(gtirb::SectionFlag::Executable);
        }
        if(Writable)
        {
            S->addFlag(gtirb::SectionFlag::Writable);
        }
        if(Initialized)
        {
            S->addFlag(gtirb::SectionFlag::Initialized);
        }

        // Mach-O Section.virtual_address()
        // is already the full virtual address
        gtirb::Addr Addr = gtirb::Addr(Section.virtual_address());
        uint64_t Size = Section.size();

        if (Initialized)
        {
            // Add allocated section contents to a single, contiguous ByteInterval.
            LIEF::span<const uint8_t> Bytes = Section.content();
            S->addByteInterval(*Context, Addr, Bytes.begin(), Bytes.end(), Size, Bytes.size());
        }
        else
        {
            // Add an uninitialized section.
            S->addByteInterval(*Context, Addr, Size, 0);
        }

        SectionProperties[S->getUUID()] = std::make_tuple(
            static_cast<uint64_t>(Section.type()),
            static_cast<uint64_t>(Section.flags())
        );
    }

    Module->addAuxData<gtirb::schema::SectionProperties>(std::move(SectionProperties));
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
