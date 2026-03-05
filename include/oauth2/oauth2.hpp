/**
 * @file oauth2.hpp
 * @brief Minimal OAuth2 token flow helpers (client credentials, refresh token) for C++.
 *
 * `oauth2` is a tiny header-only toolkit that helps you build OAuth2 token requests
 * and parse token responses in a deterministic, dependency-free way.
 *
 * Scope:
 * - Build application/x-www-form-urlencoded bodies for common OAuth2 flows:
 *   - client_credentials
 *   - refresh_token
 * - Build Authorization headers (Bearer)
 * - Parse typical token JSON responses using a minimal string-based parser
 *   (works for common providers, without requiring a full JSON library).
 *
 * Non-goals (intentionally minimal):
 * - No HTTP client included (use your own: vix/http, curl, Boost.Beast, etc.)
 * - No JWT verification or JWK/JWKS handling
 * - No PKCE / authorization_code browser flow helpers
 * - No token introspection / revocation
 * - No OpenID Connect ID token validation
 *
 * Notes:
 * - This library does not perform any network I/O.
 * - It only prepares request parts and parses common response payloads.
 *
 * Header-only. C++17+.
 */

#ifndef OAUTH2_OAUTH2_HPP
#define OAUTH2_OAUTH2_HPP

#include <cctype>
#include <cstdint>
#include <cstdlib>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace oauth2
{
  /**
   * @brief OAuth2 grant types supported by this library.
   */
  enum class GrantType
  {
    client_credentials,
    refresh_token
  };

  /**
   * @brief Options used to build OAuth2 token requests.
   *
   * You usually send these fields to the token endpoint as form-encoded payload.
   */
  struct TokenRequest
  {
    GrantType grant_type = GrantType::client_credentials;

    // Common
    std::string client_id;
    std::string client_secret;

    // Optional, provider-specific
    std::string scope;        ///< Space-separated scopes: "read write"
    std::string audience;     ///< Some providers require "audience"
    std::string resource;     ///< Some providers use "resource"
    std::string extra_params; ///< Optional already-encoded "&k=v&k2=v2" suffix (advanced)

    // Refresh token flow
    std::string refresh_token;

    // Some providers accept client credentials in the Authorization header:
    // Authorization: Basic base64(client_id:client_secret)
    bool use_basic_auth = false;

    // Some providers accept sending client_id/client_secret in body even with Basic auth.
    bool include_client_in_body = true;
  };

  /**
   * @brief Parsed OAuth2 token response (best-effort).
   *
   * Typically returned from token endpoint JSON:
   * {
   *   "access_token": "...",
   *   "token_type": "Bearer",
   *   "expires_in": 3600,
   *   "refresh_token": "...",
   *   "scope": "read write"
   * }
   */
  struct TokenResponse
  {
    bool ok = false;

    // Success fields
    std::string access_token;
    std::string token_type; ///< Usually "Bearer"
    std::string refresh_token;
    std::string scope;

    // Typically seconds until expiration
    std::int64_t expires_in = 0;

    // Error fields (RFC 6749)
    std::string error;
    std::string error_description;

    // Raw payload (useful for debugging)
    std::string raw;
  };

  /**
   * @brief A small helper representing an HTTP request to send to the token endpoint.
   *
   * This library does not send it. You plug it into your HTTP client.
   */
  struct HttpRequest
  {
    std::string method = "POST";
    std::string content_type = "application/x-www-form-urlencoded";
    std::vector<std::pair<std::string, std::string>> headers; ///< key, value
    std::string body;                                         ///< form encoded body
  };

  /**
   * @brief Build a `Bearer` Authorization header value from an access token.
   *
   * @return A string like "Bearer <token>".
   */
  inline std::string bearer_authorization(const std::string &access_token);

  /**
   * @brief Build an OAuth2 token request for a token endpoint.
   *
   * Produces:
   * - method: POST
   * - Content-Type: application/x-www-form-urlencoded
   * - Optional Authorization: Basic ... (if use_basic_auth=true)
   * - body: form-encoded OAuth2 payload
   *
   * @param req Token request parameters
   */
  inline HttpRequest build_token_request(const TokenRequest &req);

  /**
   * @brief Parse an OAuth2 token endpoint JSON response (best-effort, dependency-free).
   *
   * This parser supports the common fields used by most providers.
   * If parsing fails, `ok` will be false and `error` will contain a message.
   *
   * @param json The JSON string body returned by the token endpoint.
   */
  inline TokenResponse parse_token_response(std::string_view json);

  /**
   * @brief Convenience: Build client_credentials form body (x-www-form-urlencoded).
   */
  inline std::string build_client_credentials_body(const TokenRequest &req);

  /**
   * @brief Convenience: Build refresh_token form body (x-www-form-urlencoded).
   */
  inline std::string build_refresh_token_body(const TokenRequest &req);

  // ----------------------------
  // detail
  // ----------------------------
  namespace detail
  {
    inline bool is_unreserved(unsigned char c)
    {
      // RFC 3986 unreserved: ALPHA / DIGIT / "-" / "." / "_" / "~"
      if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return true;
      if (c == '-' || c == '.' || c == '_' || c == '~')
        return true;
      return false;
    }

    inline std::string url_encode(std::string_view s)
    {
      static const char *hex = "0123456789ABCDEF";
      std::string out;
      out.reserve(s.size() + 8);

      for (unsigned char c : s)
      {
        if (is_unreserved(c))
        {
          out.push_back((char)c);
        }
        else if (c == ' ')
        {
          // application/x-www-form-urlencoded often uses '+'
          out.push_back('+');
        }
        else
        {
          out.push_back('%');
          out.push_back(hex[(c >> 4) & 0xF]);
          out.push_back(hex[c & 0xF]);
        }
      }

      return out;
    }

    inline std::string join_kv(const std::vector<std::pair<std::string, std::string>> &kvs)
    {
      std::string out;
      for (size_t i = 0; i < kvs.size(); ++i)
      {
        if (i)
          out += "&";
        out += url_encode(kvs[i].first);
        out += "=";
        out += url_encode(kvs[i].second);
      }
      return out;
    }

    inline std::string base64_encode(std::string_view in)
    {
      static const char *tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      std::string out;
      out.reserve(((in.size() + 2) / 3) * 4);

      size_t i = 0;
      while (i + 2 < in.size())
      {
        const uint32_t v =
            ((uint32_t)(unsigned char)in[i] << 16) |
            ((uint32_t)(unsigned char)in[i + 1] << 8) |
            ((uint32_t)(unsigned char)in[i + 2]);

        out.push_back(tbl[(v >> 18) & 0x3F]);
        out.push_back(tbl[(v >> 12) & 0x3F]);
        out.push_back(tbl[(v >> 6) & 0x3F]);
        out.push_back(tbl[v & 0x3F]);
        i += 3;
      }

      if (i < in.size())
      {
        uint32_t v = (uint32_t)(unsigned char)in[i] << 16;
        out.push_back(tbl[(v >> 18) & 0x3F]);

        if (i + 1 < in.size())
        {
          v |= (uint32_t)(unsigned char)in[i + 1] << 8;
          out.push_back(tbl[(v >> 12) & 0x3F]);
          out.push_back(tbl[(v >> 6) & 0x3F]);
          out.push_back('=');
        }
        else
        {
          out.push_back(tbl[(v >> 12) & 0x3F]);
          out.push_back('=');
          out.push_back('=');
        }
      }

      return out;
    }

    inline std::string trim(std::string s)
    {
      auto is_space = [](unsigned char c)
      { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };

      while (!s.empty() && is_space((unsigned char)s.front()))
        s.erase(s.begin());
      while (!s.empty() && is_space((unsigned char)s.back()))
        s.pop_back();
      return s;
    }

    // ----------------------------
    // Minimal JSON string extraction
    // ----------------------------
    //
    // This parser is intentionally minimal:
    // - It extracts "key": "string" and "key": number
    // - It is robust enough for typical OAuth2 token responses
    //
    // It does NOT implement full JSON spec.
    //

    inline std::size_t find_key(std::string_view json, std::string_view key)
    {
      // naive: search for "key"
      const std::string needle = "\"" + std::string(key) + "\"";
      return json.find(needle);
    }

    inline std::size_t skip_ws(std::string_view s, std::size_t i)
    {
      while (i < s.size())
      {
        unsigned char c = (unsigned char)s[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
          ++i;
        else
          break;
      }
      return i;
    }

    inline bool parse_json_string(std::string_view s, std::size_t &i, std::string &out)
    {
      out.clear();
      i = skip_ws(s, i);
      if (i >= s.size() || s[i] != '"')
        return false;

      ++i; // skip opening quote

      while (i < s.size())
      {
        char c = s[i++];

        if (c == '"')
          return true;

        if (c == '\\')
        {
          if (i >= s.size())
            return false;
          char e = s[i++];

          switch (e)
          {
          case '"':
          case '\\':
          case '/':
            out.push_back(e);
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u':
            // Minimal: skip \uXXXX, keep as '?'
            if (i + 4 > s.size())
              return false;
            i += 4;
            out.push_back('?');
            break;
          default:
            return false;
          }
        }
        else
        {
          out.push_back(c);
        }
      }

      return false;
    }

    inline bool parse_json_number(std::string_view s, std::size_t &i, std::int64_t &out)
    {
      i = skip_ws(s, i);
      if (i >= s.size())
        return false;

      std::size_t start = i;

      if (s[i] == '-')
        ++i;

      bool any = false;
      while (i < s.size() && s[i] >= '0' && s[i] <= '9')
      {
        any = true;
        ++i;
      }

      if (!any)
        return false;

      const std::string num(s.substr(start, i - start));
      out = (std::int64_t)std::strtoll(num.c_str(), nullptr, 10);
      return true;
    }

    inline bool extract_string(std::string_view json, std::string_view key, std::string &out)
    {
      const auto kpos = find_key(json, key);
      if (kpos == std::string_view::npos)
        return false;

      std::size_t i = kpos + key.size() + 2; // after "key"
      i = skip_ws(json, i);
      if (i >= json.size() || json[i] != ':')
        return false;
      ++i;

      return parse_json_string(json, i, out);
    }

    inline bool extract_number(std::string_view json, std::string_view key, std::int64_t &out)
    {
      const auto kpos = find_key(json, key);
      if (kpos == std::string_view::npos)
        return false;

      std::size_t i = kpos + key.size() + 2;
      i = skip_ws(json, i);
      if (i >= json.size() || json[i] != ':')
        return false;
      ++i;

      return parse_json_number(json, i, out);
    }

    inline std::string grant_type_to_string(GrantType g)
    {
      switch (g)
      {
      case GrantType::client_credentials:
        return "client_credentials";
      case GrantType::refresh_token:
        return "refresh_token";
      default:
        return "client_credentials";
      }
    }

  } // namespace detail

  // ----------------------------
  // public API impl
  // ----------------------------

  inline std::string bearer_authorization(const std::string &access_token)
  {
    return "Bearer " + access_token;
  }

  inline std::string build_client_credentials_body(const TokenRequest &req)
  {
    if (req.client_id.empty())
      throw std::runtime_error("oauth2: missing client_id");
    if (req.client_secret.empty() && !req.use_basic_auth)
      throw std::runtime_error("oauth2: missing client_secret");

    std::vector<std::pair<std::string, std::string>> kvs;
    kvs.emplace_back("grant_type", "client_credentials");

    if (req.include_client_in_body)
    {
      kvs.emplace_back("client_id", req.client_id);
      if (!req.client_secret.empty())
        kvs.emplace_back("client_secret", req.client_secret);
    }

    if (!req.scope.empty())
      kvs.emplace_back("scope", req.scope);
    if (!req.audience.empty())
      kvs.emplace_back("audience", req.audience);
    if (!req.resource.empty())
      kvs.emplace_back("resource", req.resource);

    std::string out = detail::join_kv(kvs);

    if (!req.extra_params.empty())
    {
      if (!out.empty() && req.extra_params.front() != '&')
        out += "&";
      out += req.extra_params;
    }

    return out;
  }

  inline std::string build_refresh_token_body(const TokenRequest &req)
  {
    if (req.client_id.empty())
      throw std::runtime_error("oauth2: missing client_id");
    if (req.refresh_token.empty())
      throw std::runtime_error("oauth2: missing refresh_token");
    if (req.client_secret.empty() && !req.use_basic_auth)
      throw std::runtime_error("oauth2: missing client_secret");

    std::vector<std::pair<std::string, std::string>> kvs;
    kvs.emplace_back("grant_type", "refresh_token");
    kvs.emplace_back("refresh_token", req.refresh_token);

    if (req.include_client_in_body)
    {
      kvs.emplace_back("client_id", req.client_id);
      if (!req.client_secret.empty())
        kvs.emplace_back("client_secret", req.client_secret);
    }

    if (!req.scope.empty())
      kvs.emplace_back("scope", req.scope);

    std::string out = detail::join_kv(kvs);

    if (!req.extra_params.empty())
    {
      if (!out.empty() && req.extra_params.front() != '&')
        out += "&";
      out += req.extra_params;
    }

    return out;
  }

  inline HttpRequest build_token_request(const TokenRequest &req)
  {
    HttpRequest http{};

    http.method = "POST";
    http.content_type = "application/x-www-form-urlencoded";

    // Build body based on grant type
    TokenRequest r = req;

    if (r.grant_type == GrantType::client_credentials)
    {
      http.body = build_client_credentials_body(r);
    }
    else if (r.grant_type == GrantType::refresh_token)
    {
      http.body = build_refresh_token_body(r);
    }
    else
    {
      throw std::runtime_error("oauth2: unsupported grant_type");
    }

    // Optional Basic auth header
    if (r.use_basic_auth)
    {
      const std::string userpass = r.client_id + ":" + r.client_secret;
      const std::string b64 = detail::base64_encode(userpass);
      http.headers.emplace_back("Authorization", "Basic " + b64);
    }

    // Content-Type
    http.headers.emplace_back("Content-Type", http.content_type);

    // Accept JSON (most token endpoints respond JSON)
    http.headers.emplace_back("Accept", "application/json");

    return http;
  }

  inline TokenResponse parse_token_response(std::string_view json)
  {
    TokenResponse r{};
    r.raw.assign(json.begin(), json.end());

    // Detect error payload first
    (void)detail::extract_string(json, "error", r.error);
    (void)detail::extract_string(json, "error_description", r.error_description);

    if (!r.error.empty())
    {
      r.ok = false;
      return r;
    }

    (void)detail::extract_string(json, "access_token", r.access_token);
    (void)detail::extract_string(json, "token_type", r.token_type);
    (void)detail::extract_string(json, "refresh_token", r.refresh_token);
    (void)detail::extract_string(json, "scope", r.scope);

    std::int64_t exp = 0;
    if (detail::extract_number(json, "expires_in", exp))
      r.expires_in = exp;

    if (r.access_token.empty())
    {
      r.ok = false;
      r.error = "oauth2: missing access_token in response";
      return r;
    }

    if (r.token_type.empty())
      r.token_type = "Bearer";

    r.ok = true;
    return r;
  }

} // namespace oauth2

#endif // OAUTH2_OAUTH2_HPP
