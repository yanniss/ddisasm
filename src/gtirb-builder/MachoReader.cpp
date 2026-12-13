#include "MachoReader.h"

#include <LIEF/MachO/enums.h>
#include <LIEF/MachO/RelocationFixup.hpp>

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
        using SecFlags = LIEF::MachO::Section::FLAGS;
        uint32_t Prot = Segment->init_protection();

        bool Readable   = (Prot & static_cast<uint32_t>(VMProt::READ)) != 0;
        bool Writable   = (Prot & static_cast<uint32_t>(VMProt::WRITE)) != 0;
        bool SegExec    = (Prot & static_cast<uint32_t>(VMProt::EXECUTE)) != 0;
        bool Executable = SegExec && (Section.has(SecFlags::PURE_INSTRUCTIONS) ||
                                      Section.has(SecFlags::SOME_INSTRUCTIONS));
        bool Allocated  = Readable || Writable || SegExec;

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
    gtirb::schema::SymbolForwarding::Type SymbolForwarding;
    std::map<std::string, gtirb::Symbol *> UndefinedSymbols;
    std::set<std::pair<uint64_t, std::string>> DefinedSeen;

    auto getOrCreateExternalSymbol = [&](const std::string &SymName) -> gtirb::Symbol * {
        auto It = UndefinedSymbols.find(SymName);
        if (It != UndefinedSymbols.end())
        {
            return It->second;
        }
        gtirb::ProxyBlock *PB = Module->addProxyBlock(*Context);
        gtirb::Symbol *S = Module->addSymbol(*Context, PB, SymName);
        UndefinedSymbols.emplace(SymName, S);
        return S;
    };

    using SymType = LIEF::MachO::Symbol::TYPE;
    // Iterate over LC_SYMTAB entries
    for (const LIEF::MachO::Symbol &Sym : Macho->symbols())
    {
        // Skip N_STAB debug entries
        if ((Sym.raw_type() & 0xE0) != 0)
        {
            continue;
        }

        const std::string &Name = Sym.name();
        if (Name.empty())
        {
            continue;
        }

        if (Sym.type() == SymType::UNDEFINED)
        {
            // External dylib import
            if (!UndefinedSymbols.count(Name))
            {
                gtirb::Symbol *S = getOrCreateExternalSymbol(Name);
                UndefinedSymbols[Name] = S;
            }
        }
        else if (Sym.type() == SymType::SECTION && Sym.value() != 0)
        {
            // Defined function or global data symbol at a concrete virtual address
            uint64_t Val = Sym.value();
            if (!DefinedSeen.count({Val, Name}))
            {
                Module->addSymbol(*Context, gtirb::Addr(Val), Name);
                DefinedSeen.insert({Val, Name});
            }
        }
    }

    // Also harvest external imports from LC_DYLD_CHAINED_FIXUPS (modern macOS / ARM64)
    if (Macho->has_dyld_chained_fixups())
    {
        const auto *Fixups = Macho->dyld_chained_fixups();
        for (const auto &Binding : Fixups->bindings())
        {
            if (Binding.has_symbol())
            {
                const std::string &Name = Binding.symbol()->name();
                if (!Name.empty() && !UndefinedSymbols.count(Name))
                {
                    gtirb::Symbol *S = getOrCreateExternalSymbol(Name);
                    UndefinedSymbols[Name] = S;
                }
            }
        }
    }


    if (Macho->has_dynamic_symbol_command())
    {
        const auto *DysymCmd = Macho->dynamic_symbol_command();
        auto IndirectSyms = DysymCmd->indirect_symbols();

        for (const LIEF::MachO::Section &Sec : Macho->sections())
        {
            if (Sec.type() != LIEF::MachO::Section::TYPE::SYMBOL_STUBS)
            {
                continue;
            }

            uint32_t StubStride = Sec.reserved2();
            uint32_t IndirectIdx = Sec.reserved1();
            if (StubStride == 0)
            {
                continue;
            }

            uint64_t NumStubs = Sec.size() / StubStride;

            for (uint64_t i = 0; i < NumStubs; ++i)
            {
                if (IndirectIdx + i >= IndirectSyms.size())
                {
                    break;
                }

                const LIEF::MachO::Symbol *TargetSym = &IndirectSyms[IndirectIdx + i];
                if (!TargetSym || TargetSym->name().empty())
                {
                    continue;
                }

                const std::string &TargetName = TargetSym->name();
                auto It = UndefinedSymbols.find(TargetName);
                if (It == UndefinedSymbols.end())
                {
                    gtirb::Symbol *ExtSym = getOrCreateExternalSymbol(TargetName);
                    It = UndefinedSymbols.emplace(TargetName, ExtSym).first;
                }

                gtirb::Addr StubAddr(Sec.virtual_address() + i * StubStride);
                gtirb::Symbol *StubSym = Module->addSymbol(*Context, StubAddr, TargetName + "@stub");
                SymbolForwarding[StubSym->getUUID()] = It->second->getUUID();
            }
        }
    }

    if (!SymbolForwarding.empty())
    {
        Module->addAuxData<gtirb::schema::SymbolForwarding>(std::move(SymbolForwarding));
    }

}

void MachoReader::addEntryBlock()
{
    if (!Macho->has_entrypoint())
    {
        return;
    }

    gtirb::Addr Entry = gtirb::Addr(Macho->entrypoint());
    if (auto It = Module->findByteIntervalsOn(Entry); !It.empty())
    {
        if (gtirb::ByteInterval &Interval = *It.begin(); Interval.getAddress())
        {
            uint64_t Offset = Entry - *Interval.getAddress();
            gtirb::CodeBlock *Block = Interval.addBlock<gtirb::CodeBlock>(*Context, Offset, 0);
            Module->setEntryPoint(Block);
        }
    }

}

void MachoReader::addAuxData()
{
    // Add `binaryType` aux data table.
    using FileType = LIEF::MachO::Header::FILE_TYPE;
    std::vector<std::string> BinaryType;
    switch (Macho->header().file_type())
    {
        case FileType::DYLIB:
        case FileType::BUNDLE:
            BinaryType.emplace_back("DYN");
            BinaryType.emplace_back("SHARED");
            break;
        case FileType::EXECUTE:
            BinaryType.emplace_back("EXEC");
            break;
        case FileType::OBJECT:
            BinaryType.emplace_back("REL");
            break;
        default:
            std::cerr << "ERROR: Unsupported Mach-O file type: "
                      << static_cast<uint32_t>(Macho->header().file_type()) << "\n";
            std::exit(EXIT_FAILURE);
    }
    Module->addAuxData<gtirb::schema::BinaryType>(std::move(BinaryType));

    // Add `relocations` aux data table.
    std::set<auxdata::Relocation> RelocationTuples;
    // Classic Mach-O relocations + chained fixup rebases
    for (const LIEF::MachO::Relocation &Reloc : Macho->relocations())
    {
        if (Reloc.origin() == LIEF::MachO::Relocation::ORIGIN::CHAINED_FIXUPS)
        {
            if (!Reloc.has_symbol())
            {
                const auto &Fixup = static_cast<const LIEF::MachO::RelocationFixup &>(Reloc);
                RelocationTuples.insert(
                    {Fixup.address(), "CHAINED_REBASE", "", static_cast<int64_t>(Fixup.target()), 0, "", "MACHO"});
            }
            continue;
        }

        std::string SectionName;
        if (Reloc.has_section())
        {
            SectionName = Reloc.section()->name();
        }

        std::string SymbolName;
        if (Reloc.has_symbol())
        {
            SymbolName = Reloc.symbol()->name();
        }

        std::string Type = std::to_string(Reloc.type());
        RelocationTuples.insert({Reloc.address(), Type, SymbolName, 0, 0, SectionName, "MACHO"});
    }

    // Modern chained fixup bindings (ARM64 / macOS 12+ GOT & data pointers)
    if (Macho->has_dyld_chained_fixups())
    {
        const auto *Fixups = Macho->dyld_chained_fixups();
        for (const auto &Binding : Fixups->bindings())
        {
            std::string SymbolName;
            if (Binding.has_symbol())
            {
                SymbolName = Binding.symbol()->name();
            }

            RelocationTuples.insert(
                {Binding.address(), "CHAINED_BIND", SymbolName, Binding.addend(), 0, "", "MACHO"});
        }
    }

    // Add `libraries` aux data table (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, etc.).
    std::vector<std::string> Libraries;
    for (const LIEF::MachO::DylibCommand &Lib : Macho->libraries())
    {
        if (!Lib.name().empty())
        {
            Libraries.push_back(Lib.name());
        }
    }
    Module->addAuxData<gtirb::schema::Libraries>(std::move(Libraries));

    // Add `libraryPaths` aux data table (LC_RPATH).
    std::vector<std::string> LibraryPaths;
    for (const LIEF::MachO::RPathCommand &RPath : Macho->rpaths())
    {
        if (!RPath.path().empty())
        {
            LibraryPaths.push_back(RPath.path());
        }
    }
    Module->addAuxData<gtirb::schema::LibraryPaths>(std::move(LibraryPaths));

    // Populate the "alignment" AuxData table (section UUID -> byte alignment)
    gtirb::schema::Alignment::Type Alignment;
    for (const LIEF::MachO::Section& Sec : Macho->sections())
    {
        uint32_t AlignExp = Sec.alignment();
        if (AlignExp == 0 || AlignExp >= 64)
            continue;

        uint64_t AlignBytes = 1ULL << AlignExp;
        std::string FullName = Sec.segment()->name() + "," + Sec.name();
        for (const gtirb::Section& GtirbSec :
            Module->findSectionsOn(gtirb::Addr(Sec.virtual_address())))
        {
            if (GtirbSec.getName() == FullName)
            {
                Alignment[GtirbSec.getUUID()] = AlignBytes;
            }
        }
    }
    Module->addAuxData<gtirb::schema::Alignment>(std::move(Alignment));
}
