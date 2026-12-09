//===- RawReader.cpp --------------------------------------------*- C++ -*-===//
//
//  This code is licensed under the GNU Affero General Public License
//  as published by the Free Software Foundation, either version 3 of
//  the License, or (at your option) any later version. See the
//  LICENSE.txt file in the project root for license terms or visit
//  https://www.gnu.org/licenses/agpl.txt.
//
//===----------------------------------------------------------------------===//
#include "RawReader.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <map>

// Architecture of each Cortex-M core, under the Tag_CPU_arch names that
// ElfReader::buildArm32ArchInfo uses.
static const std::map<std::string, std::string> CortexMArch = {
    {"cortex-m0", "v6S_M"},       {"cortex-m0plus", "v6S_M"},   {"cortex-m1", "v6S_M"},
    {"cortex-m3", "v7"},          {"cortex-m4", "v7E_M"},       {"cortex-m7", "v7E_M"},
    {"cortex-m23", "v8_M_Base"},  {"cortex-m33", "v8_M_Main"},  {"cortex-m35p", "v8_M_Main"},
    {"cortex-m52", "v8_1_M_Main"}, {"cortex-m55", "v8_1_M_Main"}, {"cortex-m85", "v8_1_M_Main"},
};

std::string RawReader::cortexMArch(const std::string& Cpu)
{
    auto It = CortexMArch.find(Cpu);
    return It == CortexMArch.end() ? "" : It->second;
}

std::string RawReader::cortexMNames()
{
    std::string Names;
    for(const auto& [Name, Arch] : CortexMArch)
    {
        Names += (Names.empty() ? "" : ", ") + Name;
    }
    return Names;
}

RawReader::RawReader(std::string P, std::string N, std::shared_ptr<gtirb::Context> C,
                     gtirb::IR* I, std::vector<uint8_t> B, uint64_t Base, std::string Arch)
    : GtirbBuilder(P, N, C, I, nullptr), Bytes(std::move(B)), Base(Base), Arch(std::move(Arch))
{
}

gtirb::ErrorOr<GtirbBuilder::GTIRB> RawReader::readCortexM(const std::string& Path,
                                                            uint64_t Base, const std::string& Cpu)
{
    if(!fs::exists(Path))
    {
        return GtirbBuilder::build_error::FileNotFound;
    }
    std::string Arch = cortexMArch(Cpu);
    if(Arch.empty())
    {
        return GtirbBuilder::build_error::NotSupported;
    }
    std::ifstream File(Path, std::ios::in | std::ios::binary);
    std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(File)),
                               std::istreambuf_iterator<char>());
    // Cortex-M has a 32-bit address space: the whole image must fit below 4 GiB.
    if(Bytes.empty() || Base + Bytes.size() > 0x100000000ULL)
    {
        return GtirbBuilder::build_error::ParseError;
    }
    auto Context = std::make_shared<gtirb::Context>();
    gtirb::IR* IR = gtirb::IR::Create(*Context);
    RawReader Reader(Path, fs::path(Path).filename().string(), Context, IR, std::move(Bytes),
                     Base, Arch);
    Reader.build();
    return GTIRB{Context, IR};
}

void RawReader::initModule()
{
    Module->setBinaryPath(Path);
    Module->setFileFormat(gtirb::FileFormat::RAW);
    Module->setISA(gtirb::ISA::ARM);
    Module->setByteOrder(gtirb::ByteOrder::Little);
    Module->setPreferredAddr(gtirb::Addr(Base));
}

void RawReader::buildSections()
{
    Text = Module->addSection(*Context, ".text");
    Text->addFlag(gtirb::SectionFlag::Loaded);
    Text->addFlag(gtirb::SectionFlag::Readable);
    Text->addFlag(gtirb::SectionFlag::Executable);
    Text->addFlag(gtirb::SectionFlag::Initialized);
    Text->addByteInterval(*Context, gtirb::Addr(Base), Bytes.begin(), Bytes.end(), Bytes.size(),
                          Bytes.size());
}

void RawReader::buildSymbols()
{
    // A raw image has no symbols.
}

void RawReader::addEntryBlock()
{
    // Word 1 of the vector table is the reset handler: where execution starts.
    if(Bytes.size() < 8)
    {
        std::cerr << "\nWARNING: raw image shorter than 8 bytes: no reset vector, no entry point";
        return;
    }
    uint64_t Reset = static_cast<uint64_t>(Bytes[4]) | static_cast<uint64_t>(Bytes[5]) << 8
                     | static_cast<uint64_t>(Bytes[6]) << 16
                     | static_cast<uint64_t>(Bytes[7]) << 24;
    // Cortex-M executes only Thumb code, so the reset vector must have bit 0
    // set. The block is created at the odd address, as for an ELF entry point.
    if((Reset & 1) == 0)
    {
        std::cerr << "\nWARNING: reset vector 0x" << std::hex << Reset << std::dec
                  << " has the Thumb bit clear (no vector table at the start of the image?)";
    }
    uint64_t Entry = Reset | 1;
    if(Entry < Base || Entry >= Base + Bytes.size())
    {
        std::cerr << "\nWARNING: reset vector 0x" << std::hex << Reset << std::dec
                  << " is outside the image: no entry point (check --base)";
        return;
    }
    gtirb::ByteInterval& Interval = *Text->byte_intervals_begin();
    gtirb::CodeBlock* Block = Interval.addBlock<gtirb::CodeBlock>(*Context, Entry - Base, 0);
    Module->setEntryPoint(Block);
}

void RawReader::addAuxData()
{
    // The section tables ElfReader would write for a linked ".text" section:
    // index 1, ELF type SHT_PROGBITS (1), flags SHF_ALLOC | SHF_EXECINSTR (6),
    // alignment 4.
    std::map<gtirb::UUID, uint64_t> Alignment = {{Text->getUUID(), 4}};
    std::map<uint64_t, gtirb::UUID> SectionIndex = {{1, Text->getUUID()}};
    std::map<gtirb::UUID, std::tuple<uint64_t, uint64_t>> SectionProperties = {
        {Text->getUUID(), std::make_tuple(uint64_t(1), uint64_t(6))}};
    Module->addAuxData<gtirb::schema::Alignment>(std::move(Alignment));
    Module->addAuxData<gtirb::schema::SectionIndex>(std::move(SectionIndex));
    Module->addAuxData<gtirb::schema::SectionProperties>(std::move(SectionProperties));

    std::map<std::string, std::string> ArchInfo = {{"Profile", "Microcontroller"}, {"Arch", Arch}};
    Module->addAuxData<gtirb::schema::ArchInfo>(std::move(ArchInfo));

    std::vector<std::string> BinaryType = {"EXEC"};
    Module->addAuxData<gtirb::schema::BinaryType>(std::move(BinaryType));
}
