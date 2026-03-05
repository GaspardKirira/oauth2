# oauth2

Minimal OAuth2 token flow helpers for C++.

`oauth2` provides a small deterministic toolkit for building OAuth2 token
requests and parsing token responses.

Header-only. No external dependencies.

## Download

https://vixcpp.com/registry/pkg/gaspardkirira/oauth2

## Why oauth2?

Many modern APIs require OAuth2 authentication:

- cloud APIs
- SaaS platforms
- internal microservices
- infrastructure automation
- CI/CD integrations
- developer tools

Most OAuth2 libraries depend on large frameworks or full HTTP stacks.

`oauth2` provides a minimal alternative.

It focuses strictly on:

- building OAuth2 token requests
- parsing OAuth2 token responses
- generating Authorization headers

You plug it into any HTTP client.

No framework required.

Just simple OAuth2 helpers.

## Features

- Build OAuth2 token requests
- Client Credentials flow
- Refresh Token flow
- Form URL encoding helpers
- Bearer Authorization header generation
- Minimal JSON token response parsing
- Deterministic behavior
- Header-only simplicity

No external dependencies required.

## Installation

### Using Vix Registry

```bash
vix add @gk/oauth2
vix deps
```

### Manual

```bash
git clone https://github.com/Gaspardkirira/oauth2.git
```

Add the `include/` directory to your project.

## Dependency

Requires C++17 or newer.

The library has no external dependencies.

You provide your own HTTP client (for example):

- vix/http
- curl
- Boost.Beast
- custom networking code

## Quick examples

### Build a client credentials request

```cpp
#include <oauth2/oauth2.hpp>

int main()
{
    oauth2::TokenRequest req;

    req.grant_type = oauth2::GrantType::client_credentials;
    req.client_id = "client_id";
    req.client_secret = "client_secret";
    req.scope = "read write";

    auto http = oauth2::build_token_request(req);

    // Send http.body to your token endpoint
}
```

### Refresh an access token

```cpp
#include <oauth2/oauth2.hpp>

int main()
{
    oauth2::TokenRequest req;

    req.grant_type = oauth2::GrantType::refresh_token;
    req.client_id = "client_id";
    req.client_secret = "client_secret";
    req.refresh_token = "refresh_token_value";

    auto http = oauth2::build_token_request(req);
}
```

### Parse a token response

```cpp
#include <oauth2/oauth2.hpp>
#include <string>

int main()
{
    std::string json = R"({
        "access_token":"abc123",
        "token_type":"Bearer",
        "expires_in":3600
    })";

    auto token = oauth2::parse_token_response(json);

    if (!token.ok)
        return 1;
}
```

### Create a Bearer Authorization header

```cpp
#include <oauth2/oauth2.hpp>
#include <string>

int main()
{
    std::string header =
        oauth2::bearer_authorization("access_token");

    // header = "Bearer access_token"
}
```

## API overview

Main structures:

- `oauth2::TokenRequest`
- `oauth2::TokenResponse`
- `oauth2::HttpRequest`

Main helpers:

- `oauth2::build_token_request()`
- `oauth2::build_client_credentials_body()`
- `oauth2::build_refresh_token_body()`
- `oauth2::parse_token_response()`
- `oauth2::bearer_authorization()`

## OAuth2 workflow

Typical OAuth2 token workflow:

1. Build token request
2. Send HTTP POST to token endpoint
3. Receive JSON response
4. Parse token
5. Use Bearer token in API requests

Example Authorization header:

```text
Authorization: Bearer ACCESS_TOKEN
```

## Limitations

This implementation focuses on simplicity.

Not implemented:

- Authorization Code flow
- PKCE helpers
- JWT verification
- OpenID Connect validation
- Token introspection
- Token revocation
- HTTP networking

These features can be implemented on top of this layer.

## Complexity

| Operation               | Time complexity |
|------------------------|-----------------|
| Token request building  | O(n) |
| Token response parsing  | O(n) |
| Header generation       | O(1) |

Where `n` is the size of the request or response.

## Design principles

- Deterministic behavior
- Minimal implementation
- No framework dependencies
- Header-only simplicity
- Predictable OAuth2 helpers

This library focuses strictly on basic OAuth2 token handling.

If you need:

- full OAuth2 client frameworks
- OpenID Connect validation
- OAuth2 servers
- JWT verification

Build them on top of this layer.

## Tests

Run:

```bash
vix build
vix test
```

Tests verify:

- request construction
- token parsing
- header generation
- options validation

## License

MIT License\
Copyright (c) Gaspard Kirira

