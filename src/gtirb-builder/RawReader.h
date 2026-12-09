//===- RawReader.h ----------------------------------------------*- C++ -*-===//
//
//  This code is licensed under the GNU Affero General Public License
//  as published by the Free Software Foundation, either version 3 of
//  the License, or (at your option) any later version. See the
//  LICENSE.txt file in the project root for license terms or visit
//  https://www.gnu.org/licenses/agpl.txt.
//
//===----------------------------------------------------------------------===//
#ifndef RAW_GTIRB_BUILDER_H_
#define RAW_GTIRB_BUILDER_H_

#include <cstdint>
#include <string>
#include <vector>

#include "GtirbBuilder.h"

/// Reader for a raw Cortex-M firmware image: the bytes written to flash, with
/// no header, sections or symbols. The user gives the load address (--base)
/// and the core (--cpu, default cortex-m4). The reader builds one executable
/// ".text" section at Base, the entry point from the reset vector (word 1 of
/// the vector table, Armv7-M ARM B1.5.3), and ArchInfo (Profile, Arch) as
/// ElfReader does from .ARM.attributes. Code and data are left to the Datalog
/// analysis.
class RawReader : public GtirbBuilder
{
public:
    RawReader(std::string Path, std::string Name, std::shared_ptr<gtirb::Context> Context,
              gtirb::IR* IR, std::vector<uint8_t> Bytes, uint64_t Base, std::string Arch);

    /// Build a GTIRB IR from the raw Cortex-M image at Path, loaded at Base.
    static gtirb::ErrorOr<GTIRB> readCortexM(const std::string& Path, uint64_t Base,
                                             const std::string& Cpu);

    /// Architecture name (as ElfReader names Tag_CPU_arch) of a Cortex-M core,
    /// e.g. "cortex-m0" -> "v6S_M"; empty if the core is not known.
    static std::string cortexMArch(const std::string& Cpu);

    /// The core names accepted by cortexMArch, separated by ", ".
    static std::string cortexMNames();

protected:
    void initModule() override;
    void buildSections() override;
    void buildSymbols() override;
    void addEntryBlock() override;
    void addAuxData() override;

private:
    std::vector<uint8_t> Bytes;
    uint64_t Base;
    std::string Arch;
    gtirb::Section* Text = nullptr;
};

#endif // RAW_GTIRB_BUILDER_H_
