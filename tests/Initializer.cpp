#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

#include "UsmapGen/UsmapGen.h"

namespace {

int checks = 0;
int failures = 0;

void check(bool condition, const char* label) {
    checks++;
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        failures++;
    }
}

constexpr std::uint64_t base = 0x180000000;
constexpr std::uint32_t batch = 0x1200, secondBatch = 0x1300, singleInit = 0x1400;
constexpr std::uint32_t construct = 0x1800, secondConstruct = 0x1880, rootConstruct = 0x1900, packageConstruct = 0x1A00;
constexpr std::uint32_t hiddenClassConstruct = 0x1A40, hiddenClassGetter = 0x1A80, singleStructConstruct = 0x1AC0;
constexpr std::uint32_t stub = 0x1B00, getter = 0x1C00;
constexpr std::uint32_t packageWide = 0x3100, nameWide = 0x3180, secondWide = 0x31C0, rootWide = 0x3200;
constexpr std::uint32_t hiddenClassWide = 0x3220, singleStructWide = 0x3250;
constexpr std::uint32_t packageName = 0x3280, name = 0x3300, secondName = 0x3340, propertyName = 0x3380;
constexpr std::uint32_t singleStructName = 0x33C0;
constexpr std::uint32_t classRecords = 0x3500, structRecords = 0x3580, secondRecords = 0x35C0, hiddenClassRecord = 0x3640, dependencies = 0x3700;
constexpr std::uint32_t runA = 0x3800, runB = 0x3A00;
constexpr std::uint32_t params = 0x5100, secondParams = 0x5140, rootParams = 0x5180, packageParams = 0x5200, info = 0x5280;
constexpr std::uint32_t propertyPointers = 0x5300, descriptor = 0x5400, hiddenClassParams = 0x5500, singleStructParams = 0x5580;
constexpr std::uint32_t relocSection = 0x6000, protectorEntry = 0x7100;

//! Protected PE32+ fixture whose entry point sits in .bind so UsmapGen locates .CRT$XCU via .rdata relocations.
class RelocatedFixture final : public UsmapGen::Source {
public:
    std::vector<std::byte> bytes = std::vector<std::byte>(0x8000);
    std::uint32_t cursor = 0;

    std::uint64_t getSize() const noexcept override { return bytes.size(); }
    std::expected<void, UsmapGen::Error> read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (offset > bytes.size() || out.size() > bytes.size() - offset)
            return std::unexpected(UsmapGen::Error{"Synthetic PE read outside file"});
        std::memcpy(out.data(), bytes.data() + offset, out.size());
        return {};
    }
    template <class T> void put(std::uint32_t at, T value) {
        std::memcpy(bytes.data() + at, &value, sizeof(value));
    }
    void pointer(std::uint32_t at, std::uint32_t rva) { put(at, base + rva); }
    template <class C, std::size_t N> void text(std::uint32_t at, const C (&value)[N]) {
        std::memcpy(bytes.data() + at, value, sizeof(value));
    }
    void emit(std::initializer_list<unsigned char> values) {
        for (auto value : values) bytes[cursor++] = std::byte(value);
    }
    void relative(std::uint32_t target) {
        put(cursor, std::int32_t(target - (cursor + 4)));
        cursor += 4;
    }
    void call(std::uint32_t target) { emit({0xE8}); relative(target); }
    void lea(int reg, std::uint32_t target) {
        emit({static_cast<unsigned char>(0x48 | (reg >= 8 ? 4 : 0)), 0x8D,
              static_cast<unsigned char>(0x05 | ((reg & 7) << 3))});
        relative(target);
    }
    void parameterCall(std::uint32_t function, std::uint32_t table) {
        cursor = function;
        lea(1, info); lea(2, table); call(stub); emit({0xC3});
    }
    void emitBatch(std::uint32_t function, std::uint32_t classesRva, std::uint8_t classCount, std::uint32_t structsRva) {
        cursor = function;
        emit({0x48, 0x83, 0xEC, 0x38});
        lea(1, packageWide);
        lea(2, classesRva);
        emit({0x49, 0xB8, classCount, 0, 0, 0, 0, 0, 0, 0});
        lea(9, structsRva);
        emit({0x48, 0xC7, 0x44, 0x24, 0x20, 1, 0, 0, 0});
        emit({0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0});
        emit({0x48, 0xC7, 0x44, 0x24, 0x30, 0, 0, 0, 0});
        call(stub);
        emit({0x48, 0x83, 0xC4, 0x38, 0xC3});
    }
    void setRelocations(std::initializer_list<std::uint32_t> list) {
        std::vector<std::uint32_t> sorted(list);
        std::ranges::sort(sorted);
        std::memset(bytes.data() + relocSection, 0, 0x1000);
        std::uint32_t out = relocSection;
        std::size_t i = 0;
        while (i < sorted.size()) {
            const std::uint32_t page = sorted[i] & ~0xFFFu;
            std::size_t j = i;
            while (j < sorted.size() && (sorted[j] & ~0xFFFu) == page)
                j++;
            const std::size_t count = j - i;
            const std::size_t padded = (count + 1) & ~std::size_t(1);
            const auto blockSize = static_cast<std::uint32_t>(8 + 2 * padded);
            put<std::uint32_t>(out, page);
            put<std::uint32_t>(out + 4, blockSize);
            for (std::size_t k = 0; k < count; k++)
                put<std::uint16_t>(out + 8 + static_cast<std::uint32_t>(2 * k), static_cast<std::uint16_t>((10u << 12) | (sorted[i + k] & 0xFFFu)));
            out += blockSize;
            i = j;
        }
        put<std::uint32_t>(0x98 + 112 + 5 * 8, relocSection);
        put<std::uint32_t>(0x98 + 112 + 5 * 8 + 4, out - relocSection);
    }

    RelocatedFixture() {
        put<std::uint32_t>(0x3C, 0x80);
        put<std::uint32_t>(0x80, 0x4550);
        put<std::uint16_t>(0x84, 0x8664);
        put<std::uint16_t>(0x86, 5);
        put<std::uint16_t>(0x94, 240);
        put<std::uint16_t>(0x98, 0x20B);
        put<std::uint32_t>(0x98 + 16, protectorEntry);
        put<std::uint64_t>(0x98 + 24, base);
        put<std::uint32_t>(0x98 + 108, 16);
        put<std::uint32_t>(0x98 + 112 + 3 * 8, 0x4E00);
        put<std::uint32_t>(0x98 + 112 + 3 * 8 + 4, 12);

        struct SectionSpec {
            const char* name;
            std::uint32_t rva;
            std::uint32_t size;
            std::uint32_t access;
        };
        constexpr std::array sections{
            SectionSpec{".text", 0x1000, 0x2000, 0x60000020},
            SectionSpec{".rdata", 0x3000, 0x2000, 0x40000040},
            SectionSpec{".data", 0x5000, 0x1000, 0xC0000040},
            SectionSpec{".reloc", 0x6000, 0x1000, 0x42000040},
            SectionSpec{".bind", 0x7000, 0x1000, 0x60000000},
        };
        for (std::uint32_t i = 0; i < sections.size(); i++) {
            const auto at = 0x98 + 240 + 40 * i;
            std::memcpy(bytes.data() + at, sections[i].name, std::strlen(sections[i].name));
            put<std::uint32_t>(at + 8, sections[i].size);
            put<std::uint32_t>(at + 12, sections[i].rva);
            put<std::uint32_t>(at + 16, sections[i].size);
            put<std::uint32_t>(at + 20, sections[i].rva);
            put<std::uint32_t>(at + 36, sections[i].access);
        }

        text(packageWide, u"/Script/Synthetic");
        text(nameWide, u"FirstStruct");
        text(secondWide, u"SecondStruct");
        text(rootWide, u"UActor");
        text(packageName, "/Script/Synthetic");
        text(name, "FirstStruct");
        text(secondName, "SecondStruct");
        text(propertyName, "Value");

        pointer(classRecords, rootConstruct);
        pointer(classRecords + 8, getter);
        pointer(classRecords + 16, rootWide);
        pointer(structRecords, construct);
        pointer(structRecords + 16, nameWide);
        pointer(secondRecords, secondConstruct);
        pointer(secondRecords + 16, secondWide);

        pointer(propertyPointers, descriptor);
        pointer(descriptor, propertyName);
        put<std::uint8_t>(descriptor + 24, 0x03);
        put<std::uint16_t>(descriptor + 48, 1);

        pointer(params, packageConstruct);
        pointer(params + 24, name);
        pointer(params + 32, propertyPointers);
        put<std::uint16_t>(params + 40, 1);

        pointer(secondParams, packageConstruct);
        pointer(secondParams + 24, secondName);
        pointer(secondParams + 32, propertyPointers);
        put<std::uint16_t>(secondParams + 40, 1);

        pointer(rootParams, getter);
        pointer(rootParams + 24, dependencies);
        pointer(dependencies, packageConstruct);
        pointer(rootParams + 40, propertyPointers);
        put<std::uint32_t>(rootParams + 56, 1 | (1u << 15));
        pointer(packageParams, packageName);

        parameterCall(construct, params);
        parameterCall(secondConstruct, secondParams);
        parameterCall(rootConstruct, rootParams);
        parameterCall(packageConstruct, packageParams);
        cursor = stub; emit({0xC3});
        cursor = getter; emit({0xC3});
        cursor = protectorEntry; emit({0xC3});
        emitBatch(batch, classRecords, 1, structRecords);
        emitBatch(secondBatch, classRecords, 0, secondRecords);
    }
};

constexpr std::string_view missingTableError = "The executable has no table of C++ dynamic initializers.";

}

int main() {
    RelocatedFixture baseline;
    baseline.pointer(runA, batch);
    baseline.pointer(runA + 16, secondBatch);
    baseline.setRelocations({runA, runA + 16});
    const auto expected = UsmapGen::generateUsmap(baseline, {.compression = UsmapGen::Compression::None});
    check(bool(expected), "clean relocated initializer run with CRT zero sentinel");
    if (!expected)
        return 1;

    //! Avowed layout: .CRT$XCU code pointers and zero sentinels followed directly by four relocated .data pointers.
    RelocatedFixture trailingData;
    trailingData.pointer(runA, batch);
    trailingData.pointer(runA + 16, secondBatch);
    trailingData.pointer(runA + 24, info);
    trailingData.pointer(runA + 32, info + 8);
    trailingData.pointer(runA + 40, info + 16);
    trailingData.pointer(runA + 48, info);
    trailingData.setRelocations({runA, runA + 16, runA + 24, runA + 32, runA + 40, runA + 48});
    const auto trailingOutput = UsmapGen::generateUsmap(trailingData, {.compression = UsmapGen::Compression::None});
    check(bool(trailingOutput) && trailingOutput->bytes == expected->bytes, "trailing .data pointers trimmed without losing initializers");

    //! Leading .rdata/.data pointers with an unrelocated scalar before .CRT$XCA zero sentinel, plus trailing .rdata pointer.
    RelocatedFixture bothEnds;
    bothEnds.pointer(runA, packageWide);
    bothEnds.pointer(runA + 8, info);
    bothEnds.put<std::uint64_t>(runA + 16, 7);
    bothEnds.pointer(runA + 32, batch);
    bothEnds.pointer(runA + 48, secondBatch);
    bothEnds.pointer(runA + 56, nameWide);
    bothEnds.setRelocations({runA, runA + 8, runA + 32, runA + 48, runA + 56});
    const auto bothEndsOutput = UsmapGen::generateUsmap(bothEnds, {.compression = UsmapGen::Compression::None});
    check(bool(bothEndsOutput) && bothEndsOutput->bytes == expected->bytes, "leading and trailing non-code pointers trimmed");

    //! A longer vtable cluster with interior RTTI .rdata pointers is rejected in favor of the trimmed initializer run.
    RelocatedFixture vtableAndInitializers;
    for (std::uint32_t i = 0; i < 8; i++)
        vtableAndInitializers.pointer(runA + 8 * i, (i == 2 || i == 5) ? packageWide : stub);
    vtableAndInitializers.pointer(runB, info);
    vtableAndInitializers.pointer(runB + 8, batch);
    vtableAndInitializers.pointer(runB + 24, secondBatch);
    vtableAndInitializers.pointer(runB + 32, info + 8);
    vtableAndInitializers.setRelocations({
        runA, runA + 8, runA + 16, runA + 24, runA + 32, runA + 40, runA + 48, runA + 56,
        runB, runB + 8, runB + 24, runB + 32,
    });
    const auto vtableOutput = UsmapGen::generateUsmap(vtableAndInitializers, {.compression = UsmapGen::Compression::None});
    check(bool(vtableOutput) && vtableOutput->bytes == expected->bytes, "interior .rdata pointers still reject longer vtable runs");

    //! A longer mostly-data run with a single trailing code pointer does not beat a larger trimmed initializer table.
    RelocatedFixture mostlyData;
    for (std::uint32_t i = 0; i < 7; i++)
        mostlyData.pointer(runA + 8 * i, i == 6 ? stub : packageWide);
    mostlyData.pointer(runB, batch);
    mostlyData.pointer(runB + 16, secondBatch);
    mostlyData.pointer(runB + 24, info);
    mostlyData.pointer(runB + 32, info + 8);
    mostlyData.setRelocations({
        runA, runA + 8, runA + 16, runA + 24, runA + 32, runA + 40, runA + 48,
        runB, runB + 16, runB + 24, runB + 32,
    });
    const auto mostlyDataOutput = UsmapGen::generateUsmap(mostlyData, {.compression = UsmapGen::Compression::None});
    check(bool(mostlyDataOutput) && mostlyDataOutput->bytes == expected->bytes, "candidate ranking uses trimmed code count rather than raw run length");

    //! Interior unrelocated non-zero values (even matching a .text VA) must reject the run.
    RelocatedFixture interiorUnrelocated;
    interiorUnrelocated.pointer(runA, batch);
    interiorUnrelocated.pointer(runA + 8, stub);
    interiorUnrelocated.pointer(runA + 16, secondBatch);
    interiorUnrelocated.setRelocations({runA, runA + 16});
    const auto interiorOutput = UsmapGen::generateUsmap(interiorUnrelocated, {.compression = UsmapGen::Compression::None});
    check(!interiorOutput && interiorOutput.error().message == missingTableError, "unrelocated non-zero interior value rejected");

    //! An unrelocated .text VA between relocated .data pointers is not a relocated initializer run.
    RelocatedFixture fakeCode;
    fakeCode.pointer(runA, info);
    fakeCode.pointer(runA + 8, batch);
    fakeCode.pointer(runA + 16, info + 8);
    fakeCode.setRelocations({runA, runA + 16});
    const auto fakeOutput = UsmapGen::generateUsmap(fakeCode, {.compression = UsmapGen::Compression::None});
    check(!fakeOutput && fakeOutput.error().message == missingTableError, "unrelocated code-range value between data pointers rejected");

    //! Avowed unity-build layout: ten longer -fno-rtti vtable clusters with repeated virtual methods outrank .CRT$XCU in raw slot count.
    RelocatedFixture unityVtables;
    constexpr std::uint32_t noopInitializer = 0x1B20;
    unityVtables.cursor = noopInitializer;
    unityVtables.emit({0xC3});
    std::vector<std::uint32_t> unityRelocs;
    for (std::uint32_t cluster = 0; cluster < 10; cluster++) {
        const std::uint32_t start = 0x3800 + cluster * 0x80;
        for (std::uint32_t slot = 0; slot < 6; slot++) {
            unityVtables.pointer(start + 8 * slot, (slot % 2 == 0) ? stub : getter);
            unityRelocs.push_back(start + 8 * slot);
        }
    }
    constexpr std::uint32_t unityCrt = 0x4100;
    unityVtables.pointer(unityCrt, batch);
    unityVtables.pointer(unityCrt + 16, secondBatch);
    unityVtables.pointer(unityCrt + 24, noopInitializer);
    unityRelocs.push_back(unityCrt);
    unityRelocs.push_back(unityCrt + 16);
    unityRelocs.push_back(unityCrt + 24);
    unityVtables.setRelocations({});
    const auto withoutRelocOutput = UsmapGen::generateUsmap(unityVtables, {.compression = UsmapGen::Compression::None});
    check(bool(withoutRelocOutput) && withoutRelocOutput->bytes == expected->bytes, "unity-build .CRT$XCU beats longer -fno-rtti vtable clusters without relocations");

    //! Now populate .reloc for the same ten longer -fno-rtti vtable clusters plus .CRT$XCU at rank #11.
    std::ranges::sort(unityRelocs);
    std::uint32_t out = relocSection;
    for (std::size_t i = 0; i < unityRelocs.size();) {
        const std::uint32_t page = unityRelocs[i] & ~0xFFFu;
        std::size_t j = i;
        while (j < unityRelocs.size() && (unityRelocs[j] & ~0xFFFu) == page)
            j++;
        const std::size_t count = j - i;
        const std::size_t padded = (count + 1) & ~std::size_t(1);
        const auto blockSize = static_cast<std::uint32_t>(8 + 2 * padded);
        unityVtables.put<std::uint32_t>(out, page);
        unityVtables.put<std::uint32_t>(out + 4, blockSize);
        for (std::size_t k = 0; k < count; k++)
            unityVtables.put<std::uint16_t>(out + 8 + static_cast<std::uint32_t>(2 * k), static_cast<std::uint16_t>((10u << 12) | (unityRelocs[i + k] & 0xFFFu)));
        out += blockSize;
        i = j;
    }
    unityVtables.put<std::uint32_t>(0x98 + 112 + 5 * 8, relocSection);
    unityVtables.put<std::uint32_t>(0x98 + 112 + 5 * 8 + 4, out - relocSection);
    const auto withRelocOutput = UsmapGen::generateUsmap(unityVtables, {.compression = UsmapGen::Compression::None});
    check(bool(withRelocOutput) && withRelocOutput->bytes == expected->bytes, "unity-build .CRT$XCU beats ten longer -fno-rtti vtable clusters with relocations");

    //! Clang LTO inlined RegisterCompiledInInfo: single registrations coexist with .rdata class record arrays that have no out-of-line batch call.
    RelocatedFixture inlinedLto;
    constexpr std::uint32_t childDependencies = 0x3740;
    inlinedLto.text(hiddenClassWide, u"UInlinedBase");
    inlinedLto.text(singleStructWide, u"UnrolledStruct");
    inlinedLto.text(singleStructName, "UnrolledStruct");
    inlinedLto.pointer(hiddenClassRecord, hiddenClassConstruct);
    inlinedLto.pointer(hiddenClassRecord + 8, hiddenClassGetter);
    inlinedLto.pointer(hiddenClassRecord + 16, hiddenClassWide);
    inlinedLto.pointer(hiddenClassRecord + 24, info + 32);
    inlinedLto.pointer(hiddenClassParams, hiddenClassGetter);
    inlinedLto.pointer(hiddenClassParams + 24, dependencies);
    inlinedLto.pointer(hiddenClassParams + 40, propertyPointers);
    inlinedLto.put<std::uint32_t>(hiddenClassParams + 56, 1 | (1u << 15));
    inlinedLto.pointer(childDependencies, hiddenClassConstruct);
    inlinedLto.pointer(childDependencies + 8, packageConstruct);
    inlinedLto.pointer(rootParams + 24, childDependencies);
    inlinedLto.put<std::uint32_t>(rootParams + 56, 2 | (1u << 15));
    inlinedLto.pointer(singleStructParams, packageConstruct);
    inlinedLto.pointer(singleStructParams + 24, singleStructName);
    inlinedLto.pointer(singleStructParams + 32, propertyPointers);
    inlinedLto.put<std::uint16_t>(singleStructParams + 40, 1);
    inlinedLto.parameterCall(hiddenClassConstruct, hiddenClassParams);
    inlinedLto.parameterCall(singleStructConstruct, singleStructParams);
    inlinedLto.cursor = hiddenClassGetter;
    inlinedLto.emit({0xC3});
    inlinedLto.cursor = singleInit;
    inlinedLto.emit({0x48, 0x83, 0xEC, 0x28});
    inlinedLto.lea(1, singleStructConstruct);
    inlinedLto.lea(2, packageWide);
    inlinedLto.lea(8, singleStructWide);
    inlinedLto.call(stub);
    inlinedLto.emit({0x48, 0x83, 0xC4, 0x28, 0xC3});
    inlinedLto.pointer(runA, batch);
    inlinedLto.pointer(runA + 8, secondBatch);
    inlinedLto.pointer(runA + 16, singleInit);
    inlinedLto.setRelocations({runA, runA + 8, runA + 16});
    const auto ltoOutput = UsmapGen::generateUsmap(inlinedLto, {.compression = UsmapGen::Compression::None});
    check(bool(ltoOutput), "inlined RegisterCompiledInInfo base class record recovered before subclass dependency check");

    std::printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
