#include <oauth2/oauth2.hpp>

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>

static void test_bearer_header()
{
  const std::string tok = "abc123";
  const std::string h = oauth2::bearer_authorization(tok);
  assert(h == "Bearer abc123");
}

static void test_build_client_credentials_body_basic()
{
  oauth2::TokenRequest req;
  req.grant_type = oauth2::GrantType::client_credentials;
  req.client_id = "client";
  req.client_secret = "secret";
  req.scope = "read write";

  const std::string body = oauth2::build_client_credentials_body(req);

  // Must contain essentials
  assert(body.find("grant_type=client_credentials") != std::string::npos);
  assert(body.find("client_id=client") != std::string::npos);
  assert(body.find("client_secret=secret") != std::string::npos);
  assert(body.find("scope=read+write") != std::string::npos); // space -> '+'
}

static void test_build_refresh_token_body_basic()
{
  oauth2::TokenRequest req;
  req.grant_type = oauth2::GrantType::refresh_token;
  req.client_id = "client";
  req.client_secret = "secret";
  req.refresh_token = "r1";

  const std::string body = oauth2::build_refresh_token_body(req);

  assert(body.find("grant_type=refresh_token") != std::string::npos);
  assert(body.find("refresh_token=r1") != std::string::npos);
  assert(body.find("client_id=client") != std::string::npos);
  assert(body.find("client_secret=secret") != std::string::npos);
}

static void test_build_token_request_headers()
{
  oauth2::TokenRequest req;
  req.grant_type = oauth2::GrantType::client_credentials;
  req.client_id = "client";
  req.client_secret = "secret";
  req.use_basic_auth = true;
  req.include_client_in_body = false;

  const auto http = oauth2::build_token_request(req);

  assert(http.method == "POST");
  assert(http.content_type == "application/x-www-form-urlencoded");
  assert(!http.body.empty());

  bool has_ct = false;
  bool has_accept = false;
  bool has_auth = false;

  for (const auto &h : http.headers)
  {
    if (h.first == "Content-Type")
      has_ct = true;
    if (h.first == "Accept")
      has_accept = true;
    if (h.first == "Authorization")
      has_auth = true;
  }

  assert(has_ct);
  assert(has_accept);
  assert(has_auth);
}

static void test_parse_token_response_success()
{
  const std::string json =
      R"({"access_token":"t","token_type":"Bearer","expires_in":3600,"refresh_token":"r","scope":"read write"})";

  auto r = oauth2::parse_token_response(json);

  assert(r.ok);
  assert(r.access_token == "t");
  assert(r.token_type == "Bearer");
  assert(r.expires_in == 3600);
  assert(r.refresh_token == "r");
  // Our minimal parser should read this string as-is (with space)
  assert(r.scope == "read write");
  assert(r.error.empty());
}

static void test_parse_token_response_error()
{
  const std::string json =
      R"({"error":"invalid_client","error_description":"bad credentials"})";

  auto r = oauth2::parse_token_response(json);

  assert(!r.ok);
  assert(r.error == "invalid_client");
  assert(r.error_description == "bad credentials");
}

static void test_parse_token_response_missing_access_token()
{
  const std::string json = R"({"token_type":"Bearer"})";

  auto r = oauth2::parse_token_response(json);

  assert(!r.ok);
  assert(!r.error.empty());
}

static void test_throws_on_missing_required_fields()
{
  // client_credentials missing client_id
  try
  {
    oauth2::TokenRequest req;
    req.grant_type = oauth2::GrantType::client_credentials;
    req.client_secret = "secret";
    (void)oauth2::build_client_credentials_body(req);
    assert(false && "expected throw");
  }
  catch (const std::exception &)
  {
  }

  // refresh_token missing refresh_token
  try
  {
    oauth2::TokenRequest req;
    req.grant_type = oauth2::GrantType::refresh_token;
    req.client_id = "client";
    req.client_secret = "secret";
    (void)oauth2::build_refresh_token_body(req);
    assert(false && "expected throw");
  }
  catch (const std::exception &)
  {
  }
}

int main()
{
  test_bearer_header();
  test_build_client_credentials_body_basic();
  test_build_refresh_token_body_basic();
  test_build_token_request_headers();
  test_parse_token_response_success();
  test_parse_token_response_error();
  test_parse_token_response_missing_access_token();
  test_throws_on_missing_required_fields();

  std::cout << "[oauth2] test_basic.cpp OK\n";
  return 0;
}
