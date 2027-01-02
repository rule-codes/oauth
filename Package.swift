// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "oauth",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "OAuth", targets: ["OAuth"]),
        .library(name: "OAuth Discovery", targets: ["OAuth Discovery"]),
        .library(name: "OAuth Test Support", targets: ["OAuth Test Support"]),
    ],
    traits: [
        .trait(name: "Discovery", description: "OAuth Discovery: the authorization server of a protected resource, found over public addresses only")
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/random", branch: "main"),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/clock", branch: "main"),
        .package(url: "https://github.com/rule-codes/domain-name-system", branch: "main"),
        .package(url: "https://github.com/rule-codes/http", branch: "main"),
        .package(
            url: "https://github.com/rule-codes/http-client",
            branch: "main",
            traits: [.defaults, .trait(name: "Public", condition: .when(traits: ["Discovery"]))]
        ),
        .package(url: "https://github.com/rule-codes/ietf-rfc-1035", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-3986", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-6749", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-6750", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7591", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-7636", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8259", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8414", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8628", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-8707", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9110", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9207", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-9728", branch: "main"),
        .package(url: "https://github.com/rule-codes/ip-address", branch: "main"),
        .package(url: "https://github.com/rule-codes/secret", branch: "main"),
        .package(url: "https://github.com/rule-codes/time", branch: "main"),
        .package(url: "https://github.com/rule-codes/whatwg-url", branch: "main"),
        .package(url: "https://github.com/rule-codes/product", branch: "main", traits: ["Macro"]),
    ],
    targets: [
        .target(
            name: "OAuth",
            dependencies: [
                .product(name: "Byte", package: "byte"),
                .product(name: "Clock Concurrency", package: "clock"),
                .product(name: "HTTP", package: "http"),
                .product(name: "HTTP Client", package: "http-client"),
                .product(name: "IETF RFC 3986", package: "ietf-rfc-3986"),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749"),
                .product(name: "IETF RFC 6750", package: "ietf-rfc-6750"),
                .product(name: "IETF RFC 7591", package: "ietf-rfc-7591"),
                .product(name: "IETF RFC 7636", package: "ietf-rfc-7636"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "IETF RFC 8414", package: "ietf-rfc-8414"),
                .product(name: "IETF RFC 8628", package: "ietf-rfc-8628"),
                .product(name: "IETF RFC 8707", package: "ietf-rfc-8707"),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110"),
                .product(name: "IETF RFC 9207", package: "ietf-rfc-9207"),
                .product(name: "IETF RFC 9728", package: "ietf-rfc-9728"),
                .product(name: "Secret", package: "secret"),
                .product(name: "Time", package: "time"),
                .product(name: "WHATWG URL Form Encoding", package: "whatwg-url"),
                .product(name: "Product Macro", package: "product"),
            ]
        ),
        .target(
            name: "OAuth Discovery",
            dependencies: [
                .target(name: "OAuth"),
                .product(name: "Byte", package: "byte", condition: .when(traits: ["Discovery"])),
                .product(name: "Clock Concurrency", package: "clock", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP", package: "http", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP Client", package: "http-client", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP Client Public", package: "http-client", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 3986", package: "ietf-rfc-3986", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 8707", package: "ietf-rfc-8707", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 9207", package: "ietf-rfc-9207", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 9728", package: "ietf-rfc-9728", condition: .when(traits: ["Discovery"])),
            ]
        ),
        .target(
            name: "OAuth Test Support",
            dependencies: [
                .target(name: "OAuth"),
                .product(name: "HTTP Client", package: "http-client"),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749"),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110"),
            ]
        ),
        .testTarget(
            name: "OAuth Tests",
            dependencies: [
                .target(name: "OAuth"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Clock Concurrency", package: "clock"),
                .product(name: "HTTP", package: "http"),
                .product(name: "HTTP Client", package: "http-client"),
                .product(name: "IETF RFC 3986", package: "ietf-rfc-3986"),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749"),
                .product(name: "IETF RFC 6750", package: "ietf-rfc-6750"),
                .product(name: "IETF RFC 7591", package: "ietf-rfc-7591"),
                .product(name: "IETF RFC 7636", package: "ietf-rfc-7636"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "IETF RFC 8414", package: "ietf-rfc-8414"),
                .product(name: "IETF RFC 8628", package: "ietf-rfc-8628"),
                .product(name: "IETF RFC 8707", package: "ietf-rfc-8707"),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110"),
                .product(name: "IETF RFC 9207", package: "ietf-rfc-9207"),
                .product(name: "Random", package: "random"),
                .product(name: "Time", package: "time"),
            ]
        ),
        .testTarget(
            name: "OAuth Test Support Tests",
            dependencies: [
                .target(name: "OAuth Test Support"),
                .product(name: "Byte", package: "byte"),
                .product(name: "HTTP", package: "http"),
                .product(name: "HTTP Client", package: "http-client"),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749"),
                .product(name: "IETF RFC 6750", package: "ietf-rfc-6750"),
                .product(name: "Time", package: "time"),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110"),
            ]
        ),
        .testTarget(
            name: "OAuth Discovery Tests",
            dependencies: [
                .target(name: "OAuth"),
                .target(name: "OAuth Discovery"),
                .product(name: "Byte", package: "byte", condition: .when(traits: ["Discovery"])),
                .product(name: "Clock Concurrency", package: "clock", condition: .when(traits: ["Discovery"])),
                .product(name: "Domain Name System", package: "domain-name-system", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP", package: "http", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP Client", package: "http-client", condition: .when(traits: ["Discovery"])),
                .product(name: "HTTP Client Public", package: "http-client", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 1035", package: "ietf-rfc-1035", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 3986", package: "ietf-rfc-3986", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 8707", package: "ietf-rfc-8707", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 9110", package: "ietf-rfc-9110", condition: .when(traits: ["Discovery"])),
                .product(name: "IETF RFC 9728", package: "ietf-rfc-9728", condition: .when(traits: ["Discovery"])),
                .product(name: "IP Address", package: "ip-address", condition: .when(traits: ["Discovery"])),
                .product(name: "Time", package: "time", condition: .when(traits: ["Discovery"])),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
