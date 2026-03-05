#include <oauth2/oauth2.hpp>

#include <iostream>

static void run_example()
{
  std::string access_token = "abc123";

  std::string header = oauth2::bearer_authorization(access_token);

  std::cout << "Authorization header:\n";
  std::cout << "Authorization: " << header << "\n";
}

int main()
{
  run_example();
}
