#include <array>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

#include "UsmapGen/Image.h"
#include "UsmapGen/Reflection.h"
#include "UsmapGen/Schema.h"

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

enum class EngineLayout { Ue50, Ue51, Ue53 };

struct PropertySpec {
    const char* name;
    std::uint8_t kind;
    std::uint16_t offset;
    std::uint16_t arrayDim = 1;
    std::uint32_t referenceStructIndex = 0;
};

struct StructSpec {
    const char* name;
    std::uint16_t size;
    std::uint16_t align;
    std::vector<PropertySpec> properties;
};

constexpr std::uint64_t base = 0x180000000;
constexpr std::uint32_t entry = 0x1000, startup = 0x1100, batch = 0x1200;
constexpr std::uint32_t rootConstruct = 0x1900, packageConstruct = 0x1A00, stub = 0x1B00, getter = 0x1C00;
constexpr std::uint32_t structConstructBase = 0x2000;
constexpr std::uint32_t packageWide = 0x3100, rootWide = 0x3200, packageName = 0x3280;
constexpr std::uint32_t wideNamesBase = 0x3400, asciiNamesBase = 0x3800;
constexpr std::uint32_t classRecords = 0x4100, structRecords = 0x4200, initializers = 0x4500, dependencies = 0x4600;
constexpr std::uint32_t rootParams = 0x5100, packageParams = 0x5200, info = 0x5280;
constexpr std::uint32_t structParamsBase = 0x5400, pointerPoolBase = 0x5800, descriptorPoolBase = 0x6000;

constexpr std::uint8_t kindInt = 0x03;
constexpr std::uint8_t kindFloat = 0x0A;
constexpr std::uint8_t kindDouble = 0x0B;
constexpr std::uint8_t kindArray = 0x16;
constexpr std::uint8_t kindStruct = 0x19;
constexpr std::uint8_t kindLwc = 0x20;
constexpr std::uint8_t wireInt = 2;
constexpr std::uint8_t wireFloat = 3;
constexpr std::uint8_t wireDouble = 7;
constexpr std::uint8_t wireArray = 8;
constexpr std::uint8_t wireStruct = 9;

//! Synthetic PE fixture exercising LargeWorldCoordinatesReal detection across UE 5.0, 5.1-5.2, and 5.3+ layouts.
class Fixture final : public UsmapGen::Source {
public:
    std::vector<std::byte> bytes = std::vector<std::byte>(0x9000);
    std::uint32_t cursor = 0;
    std::uint32_t wideCursor = wideNamesBase;
    std::uint32_t asciiCursor = asciiNamesBase;
    std::uint32_t pointerCursor = pointerPoolBase;
    std::uint32_t descriptorCursor = descriptorPoolBase;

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

    std::uint32_t addAscii(const char* text) {
        const std::uint32_t at = asciiCursor;
        const std::size_t len = std::strlen(text) + 1;
        std::memcpy(bytes.data() + at, text, len);
        asciiCursor += static_cast<std::uint32_t>((len + 7) & ~std::size_t(7));
        return at;
    }

    std::uint32_t addWide(const char* text) {
        const std::uint32_t at = wideCursor;
        const std::size_t len = std::strlen(text);
        for (std::size_t i = 0; i <= len; i++)
            put<char16_t>(at + static_cast<std::uint32_t>(i * 2), static_cast<char16_t>(text[i]));
        wideCursor += static_cast<std::uint32_t>(((len + 1) * 2 + 7) & ~std::size_t(7));
        return at;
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
        lea(1, info);
        lea(2, table);
        call(stub);
        emit({0xC3});
    }

    std::uint32_t emitProperties(EngineLayout layout, const std::vector<PropertySpec>& props) {
        const std::uint32_t arrayAt = pointerCursor;
        const std::size_t count = props.size();
        pointerCursor += static_cast<std::uint32_t>(count * 8);
        for (std::size_t i = 0; i < count; i++) {
            const std::uint32_t entryAt = descriptorCursor;
            descriptorCursor += 0x60;
            const PropertySpec& spec = props[count - 1 - i];
            const std::uint32_t nameAt = addAscii(spec.name);
            pointer(arrayAt + static_cast<std::uint32_t>(i * 8), entryAt);
            pointer(entryAt, nameAt);
            put<std::uint8_t>(entryAt + 0x18, spec.kind);
            if (layout == EngineLayout::Ue53) {
                put<std::uint16_t>(entryAt + 0x30, spec.arrayDim);
                put<std::uint16_t>(entryAt + 0x32, spec.offset);
                if (spec.kind == kindStruct)
                    pointer(entryAt + 0x38, structConstructBase + spec.referenceStructIndex * 0x40);
            } else {
                put<std::uint32_t>(entryAt + 0x20, spec.arrayDim);
                put<std::uint16_t>(entryAt + (layout == EngineLayout::Ue50 ? 0x24 : 0x38), spec.offset);
                if (spec.kind == kindStruct)
                    pointer(entryAt + (layout == EngineLayout::Ue50 ? 0x28 : 0x40), structConstructBase + spec.referenceStructIndex * 0x40);
            }
        }
        return arrayAt;
    }

    Fixture(EngineLayout layout, const std::vector<StructSpec>& structs, const std::vector<PropertySpec>& classProps = {}) {
        put<std::uint32_t>(0x3C, 0x80);
        put<std::uint32_t>(0x80, 0x4550);
        put<std::uint16_t>(0x84, 0x8664);
        put<std::uint16_t>(0x86, 3);
        put<std::uint16_t>(0x94, 240);
        put<std::uint16_t>(0x98, 0x20B);
        put<std::uint32_t>(0x98 + 16, entry);
        put<std::uint64_t>(0x98 + 24, base);
        put<std::uint32_t>(0x98 + 108, 16);
        put<std::uint32_t>(0x98 + 112 + 24, 0x4E00);
        put<std::uint32_t>(0x98 + 112 + 28, 12);
        constexpr std::array names{".text", ".rdata", ".data"};
        for (std::uint32_t i = 0; i < names.size(); i++) {
            const auto at = 0x188 + 40 * i;
            std::memcpy(bytes.data() + at, names[i], std::strlen(names[i]));
            put<std::uint32_t>(at + 8, i == 0 ? 0x2000 : 0x4000);
            put<std::uint32_t>(at + 12, i == 0 ? 0x1000 : (i == 1 ? 0x3000 : 0x5000));
            put<std::uint32_t>(at + 16, i == 0 ? 0x2000 : 0x4000);
            put<std::uint32_t>(at + 20, i == 0 ? 0x1000 : (i == 1 ? 0x3000 : 0x5000));
        }

        const char* pkg = "/Script/Synthetic";
        for (std::size_t i = 0; i <= std::strlen(pkg); i++)
            put<char16_t>(packageWide + static_cast<std::uint32_t>(i * 2), static_cast<char16_t>(pkg[i]));
        std::memcpy(bytes.data() + packageName, pkg, std::strlen(pkg) + 1);
        const char* root = "UActor";
        for (std::size_t i = 0; i <= std::strlen(root); i++)
            put<char16_t>(rootWide + static_cast<std::uint32_t>(i * 2), static_cast<char16_t>(root[i]));

        pointer(initializers, batch);
        pointer(classRecords, rootConstruct);
        pointer(classRecords + 8, getter);
        pointer(classRecords + 16, rootWide);
        pointer(packageParams, packageName);

        pointer(rootParams, getter);
        pointer(rootParams + 0x18, dependencies);
        pointer(dependencies, packageConstruct);
        const std::uint32_t classPropArray = classProps.empty() ? 0 : emitProperties(layout, classProps);
        if (layout == EngineLayout::Ue53) {
            pointer(rootParams + 0x28, classPropArray);
            put<std::uint32_t>(rootParams + 0x38, 1u | (static_cast<std::uint32_t>(classProps.size()) << 15));
        } else {
            pointer(rootParams + 0x28, classPropArray);
            put<std::uint32_t>(rootParams + 0x38, 1u);
            put<std::uint32_t>(rootParams + 0x40, static_cast<std::uint32_t>(classProps.size()));
        }

        for (std::size_t i = 0; i < structs.size(); i++) {
            const StructSpec& spec = structs[i];
            const std::uint32_t recAt = structRecords + static_cast<std::uint32_t>(i * 0x28);
            const std::uint32_t fnAt = structConstructBase + static_cast<std::uint32_t>(i * 0x40);
            const std::uint32_t paramAt = structParamsBase + static_cast<std::uint32_t>(i * 0x60);
            const std::uint32_t wideAt = addWide(spec.name);
            const std::uint32_t asciiAt = addAscii(spec.name);
            const std::uint32_t propArray = spec.properties.empty() ? 0 : emitProperties(layout, spec.properties);

            pointer(recAt, fnAt);
            pointer(recAt + 0x10, wideAt);

            pointer(paramAt, packageConstruct);
            pointer(paramAt + 0x18, asciiAt);
            if (layout == EngineLayout::Ue53) {
                pointer(paramAt + 0x20, propArray);
                put<std::uint16_t>(paramAt + 0x28, static_cast<std::uint16_t>(spec.properties.size()));
                put<std::uint16_t>(paramAt + 0x2A, spec.size);
                put<std::uint16_t>(paramAt + 0x2C, spec.align);
            } else {
                put<std::uint64_t>(paramAt + 0x20, spec.size);
                put<std::uint64_t>(paramAt + 0x28, spec.align);
                pointer(paramAt + 0x30, propArray);
                put<std::uint32_t>(paramAt + 0x38, static_cast<std::uint32_t>(spec.properties.size()));
            }
            parameterCall(fnAt, paramAt);
        }

        parameterCall(rootConstruct, rootParams);
        parameterCall(packageConstruct, packageParams);
        cursor = stub;
        emit({0xC3});
        cursor = getter;
        emit({0xC3});
        cursor = entry;
        call(startup);
        emit({0xC3});
        cursor = startup;
        lea(1, initializers);
        lea(2, initializers + 8);
        call(stub);
        emit({0xC3});
        cursor = batch;
        emit({0x48, 0x83, 0xEC, 0x38});
        lea(1, packageWide);
        lea(2, classRecords);
        emit({0x49, 0xB8, 1, 0, 0, 0, 0, 0, 0, 0});
        lea(9, structRecords);
        emit({0x48, 0xC7, 0x44, 0x24, 0x20, static_cast<unsigned char>(structs.size()), 0, 0, 0});
        emit({0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0});
        emit({0x48, 0xC7, 0x44, 0x24, 0x30, 0, 0, 0, 0});
        call(stub);
        emit({0x48, 0x83, 0xC4, 0x38, 0xC3});
    }
};

std::expected<UsmapGen::Schema, UsmapGen::Error> read(const Fixture& fixture) {
    UsmapGen::Image image(fixture);
    if (auto opened = image.open(); !opened)
        return std::unexpected(opened.error());
    return UsmapGen::readReflection(image);
}

void checkVectorLayout(EngineLayout layout, const char* label, bool isFloat) {
    const std::uint16_t elem = isFloat ? 4 : 8;
    const std::uint8_t wire = isFloat ? wireFloat : wireDouble;
    std::vector<StructSpec> structs{
        {"Vector", static_cast<std::uint16_t>(elem * 3), elem, {
            {"X", kindLwc, 0},
            {"Y", kindLwc, elem},
            {"Z", kindLwc, static_cast<std::uint16_t>(elem * 2)},
        }},
        {"Vector4", static_cast<std::uint16_t>(elem * 4), 16, {
            {"X", kindLwc, 0},
            {"Y", kindLwc, elem},
            {"Z", kindLwc, static_cast<std::uint16_t>(elem * 2)},
            {"W", kindLwc, static_cast<std::uint16_t>(elem * 3)},
        }},
        {"ContainerHolder", static_cast<std::uint16_t>(elem * 9), elem, {
            {"Samples", kindArray, 0},
            {"Samples_Inner", kindLwc, 0},
            {"Radius", kindLwc, 16},
            {"Anchor", kindStruct, static_cast<std::uint16_t>(elem * 6), 1, 0},
        }},
    };
    const auto out = read(Fixture(layout, structs));
    if (!out)
        std::fprintf(stderr, "%s: %s\n", label, out.error().message.c_str());
    check(bool(out), label);
    if (!out)
        return;
    std::vector<std::uint8_t> tags;
    for (const auto& node : out->types)
        tags.push_back(static_cast<std::uint8_t>(node.type));
    check(tags == std::vector<std::uint8_t>{wire, wire, wire, wire, wire, wire, wire, wireArray, wire, wire, wireStruct}, label);
}

void checkFailure(const Fixture& fixture, std::string_view expectedError, const char* label) {
    const auto out = read(fixture);
    check(!out && out.error().message.find(expectedError) != std::string::npos, label);
    if (out)
        std::fprintf(stderr, "unexpected success: %s\n", label);
    else if (out.error().message.find(expectedError) == std::string::npos)
        std::fprintf(stderr, "wrong error for %s: %s\n", label, out.error().message.c_str());
}

}

int main() {
    for (const auto [layout, name] : {
             std::pair{EngineLayout::Ue50, "UE5.0"},
             std::pair{EngineLayout::Ue51, "UE5.1-5.2"},
             std::pair{EngineLayout::Ue53, "UE5.3+"},
         }) {
        checkVectorLayout(layout, (std::string(name) + " double").c_str(), false);
        checkVectorLayout(layout, (std::string(name) + " float").c_str(), true);
    }

    const StructSpec vector{"Vector", 12, 4, {{"X", kindLwc, 0}, {"Y", kindLwc, 4}, {"Z", kindLwc, 8}}};
    const auto scalarOnly = read(Fixture(EngineLayout::Ue51, {vector}));
    check(scalarOnly && scalarOnly->types.size() == 3 && scalarOnly->types[0].type == UsmapGen::PropertyType::Float,
          "UE5.1 scalar-only layout without a struct pointer to disambiguate it");
    for (const PropertySpec prior : {PropertySpec{"Scalar", kindDouble, 0}, PropertySpec{"Array", kindInt, 0, 2}}) {
        checkFailure(Fixture(EngineLayout::Ue53, {vector, {"Mixed", 8, 8, {prior, {"Radius", kindLwc, 4}}}}),
                     "conflicting", "preceding scalar or fixed array overlaps FReal");
    }

    //! An arbitrary pair of fields with an eight-byte gap is not proof of double precision.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"Padded", 16, 8, {{"A", kindLwc, 0}, {"B", kindLwc, 8}}},
                     {"RefUser", 4, 4, {{"Ref", kindStruct, 0, 1, 0}}},
                 }),
                 "does not determine", "unreflected fields cannot prove precision");

    //! Zeroed layout metadata fails closed instead of guessing double.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"Vector", 0, 0, {{"X", kindLwc, 0}, {"Y", kindLwc, 0}, {"Z", kindLwc, 0}, {"Self", kindStruct, 0, 1, 0}}},
                 }),
                 "Invalid", "zeroed metadata fails closed");

    //! A single alignas(8) LWC scalar struct fits both 4 and 8 bytes and fails closed.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"SingleScalar", 8, 8, {{"Value", kindLwc, 0}}},
                     {"RefUser", 4, 4, {{"Ref", kindStruct, 0, 1, 0}}},
                 }),
                 "does not determine", "ambiguous single scalar fails closed");

    //! A single trailing LWC class property at an 8-byte offset cannot distinguish float from double.
    checkFailure(Fixture(EngineLayout::Ue53, {{"Plain", 4, 4, {{"Dummy", kindInt, 0}}}}, {{"Value", kindLwc, 8}}),
                 "does not determine", "ambiguous class property fails closed");

    //! Conflicting float and double structs fail closed.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"Vector", 12, 4, {{"X", kindLwc, 0}, {"Y", kindLwc, 4}, {"Z", kindLwc, 8}}},
                     {"Vector2D", 16, 8, {{"X", kindLwc, 0}, {"Y", kindLwc, 8}}},
                     {"RefUser", 4, 4, {{"Ref", kindStruct, 0, 1, 0}}},
                 }),
                 "conflicting", "conflicting float and double structs fail closed");

    //! Overlapping LWC offsets fail closed.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"Overlap", 16, 8, {{"A", kindLwc, 0}, {"B", kindLwc, 0}}},
                     {"RefUser", 4, 4, {{"Ref", kindStruct, 0, 1, 0}}},
                 }),
                 "conflicting", "overlapping LWC offsets fail closed");

    //! Double struct paired with a mixed struct overflowing under double fails closed.
    checkFailure(Fixture(EngineLayout::Ue51, {
                     {"Ref", 4, 4, {{"Dummy", kindInt, 0}}},
                     {"Vector", 24, 8, {{"X", kindLwc, 0}, {"Y", kindLwc, 8}, {"Z", kindLwc, 16}}},
                     {"OverflowStruct", 12, 4, {{"Pad", kindInt, 0}, {"Val", kindLwc, 8}}},
                     {"RefUser", 4, 4, {{"Ref", kindStruct, 0, 1, 0}}},
                 }),
                 "conflicting", "mixed overflow conflicts with double witness");

    //! Non-LWC structs with zeroed size/align remain unaffected.
    const Fixture nonLwc(EngineLayout::Ue51, {{"Plain", 0, 0, {{"Count", kindInt, 0}, {"Ratio", kindFloat, 0}, {"Exact", kindDouble, 0}}}});
    const auto nonLwcOut = read(nonLwc);
    check(nonLwcOut && nonLwcOut->types.size() == 3 &&
              static_cast<std::uint8_t>(nonLwcOut->types[0].type) == wireInt &&
              static_cast<std::uint8_t>(nonLwcOut->types[1].type) == wireFloat &&
              static_cast<std::uint8_t>(nonLwcOut->types[2].type) == wireDouble,
          "non-LWC types unchanged");

    std::printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
