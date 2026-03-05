#include <oauth2/oauth2.hpp>

#include <iostream>

static void run_example()
{
  oauth2::TokenRequest req;

  req.grant_type = oauth2::GrantType::refresh_token;
  req.client_id = "client_id";
  req.client_secret = "client_secret";
  req.refresh_token = "refresh_token_value";

  auto http = oauth2::build_token_request(req);

  std::cout << "Refresh token request body:\n";
  std::cout << http.body << "\n";
}

int main()
{
  run_example();
}
