#include "MachoLoader.h"

void MachoSymbolLoader(const gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    // Feed Mach-O relocations & chained fixups into Soufflé's "relocation" relation.
    if(auto *Relocations = Module.getAuxData<gtirb::schema::Relocations>())
    {
        relations::insert(Program, "relocation", *Relocations);
    }

    // Feed GTIRB symbols into Soufflé's "symbol" relation
    // Tuple: {Addr, Size, Type, Binding, Visibility, SectionIndex, OriginTable, TableIndex, Name}
    std::vector<relations::Symbol> Symbols;
    for(const auto &Symbol : Module.symbols())
    {
        std::string Name = Symbol.getName();
        gtirb::Addr Addr = Symbol.getAddress().value_or(gtirb::Addr(0));

        std::string Type = "NOTYPE";
        std::string Binding = "GLOBAL";
        std::string Visibility = "DEFAULT";
        uint64_t Size = 0;
        uint64_t SectionIndex = 0;

        if(auto *Referent = Symbol.getReferent<gtirb::CodeBlock>())
        {
            Type = "FUNC";
            Size = Referent->getSize();
        }
        else if(auto *DataReferent = Symbol.getReferent<gtirb::DataBlock>())
        {
            Type = "OBJECT";
            Size = DataReferent->getSize();
        }
        else if(Symbol.getAddress().has_value())
        {
            // Check if the symbol's address falls inside an executable section
            for(const auto &Section : Module.findSectionsOn(*Symbol.getAddress()))
            {
                if(Section.isFlagSet(gtirb::SectionFlag::Executable))
                {
                    Type = "FUNC";
                    break;
                }
            }
        }

        Symbols.push_back(
            {Addr, Size, Type, Binding, Visibility, SectionIndex, "MACHO", 0, Name});
    }

    relations::insert(Program, "symbol", std::move(Symbols));
}
