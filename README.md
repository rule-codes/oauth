# oauth

A program gets a token from an authorization server and keeps it fresh.

Class: composition.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/oauth", branch: "main")`
- `.product(name: "OAuth", package: "oauth")`
- `.product(name: "OAuth Discovery", package: "oauth")`, which needs `traits: ["Discovery"]` on the `.package` line

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `HTTP` here has the same name as the one of Zewo/zewo, and no alias is known to build both into one app.

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `OAuth` (library)
- `OAuth Discovery` (library)
- `OAuth Test Support` (library)

## Traits

- `Discovery`

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### OAuth

- `OAuth` (enum)
- `OAuth.Attempt` (struct)
- `OAuth.Client` (struct)
- `OAuth.Client.Authentication` (enum)
- `OAuth.Credential` (class)
- `OAuth.Device` (struct)
- `OAuth.Endpoint` (struct)
- `OAuth.Endpoint.Role` (enum)
- `OAuth.Error` (enum)
- `OAuth.Hidden` (struct)
- `OAuth.Server` (struct)
- `OAuth.Server.Metadata` (struct)
- `OAuth.Store` (enum)
- `OAuth.Store.Error` (enum)
- `OAuth.Store.Memory` (class)
- `OAuth.Store.Protocol` (protocol)
- `OAuth.Token` (struct)

### OAuth_Discovery

- `OAuth.Discovery` (struct)
