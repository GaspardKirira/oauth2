#include <oauth2/oauth2.hpp>

#include <iostream>

static void run_example()
{
  oauth2::TokenRequest req;

  req.grant_type = oauth2::GrantType::client_credentials;
  req.client_id = "my_client_id";
  req.client_secret = "my_client_secret";
  req.scope = "read write";

  auto http = oauth2::build_token_request(req);

  std::cout << "HTTP Method: " << http.method << "\n";
  std::cout << "Body: " << http.body << "\n";

  std::cout << "Headers:\n";

  for (const auto &h : http.headers)
  {
    std::cout << "  " << h.first << ": " << h.second << "\n";
  }
}

int main()
{
  run_example();
}
