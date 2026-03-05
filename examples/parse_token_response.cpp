#include <oauth2/oauth2.hpp>

#include <iostream>

static void run_example()
{
  std::string json = R"({
    "access_token":"abc123",
    "token_type":"Bearer",
    "expires_in":3600,
    "refresh_token":"xyz789",
    "scope":"read write"
  })";

  auto token = oauth2::parse_token_response(json);

  if (!token.ok)
  {
    std::cout << "Error: " << token.error << "\n";
    return;
  }

  std::cout << "Access token: " << token.access_token << "\n";
  std::cout << "Token type: " << token.token_type << "\n";
  std::cout << "Expires in: " << token.expires_in << "\n";
}

int main()
{
  run_example();
}
