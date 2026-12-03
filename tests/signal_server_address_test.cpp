#include "signal_server_address.h"

#include <iostream>
#include <string>

int main() {
  int failures = 0;
  auto expect = [&failures](const std::string& got, const std::string& want) {
    if (got != want) { std::cerr << "FAIL: got " << got << " want " << want << std::endl; ++failures; }
  };
  using minirtc::WithAccessToken;
  const std::string t = "cdt_AbC-_09";
  expect(WithAccessToken("wss://h:9099", ""), "wss://h:9099");
  expect(WithAccessToken("wss://h:9099", t), "wss://h:9099/?token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099/sig", t), "wss://h:9099/sig?token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099/?a=1", t), "wss://h:9099/?a=1&token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099/?token=old&a=1", t), "wss://h:9099/?a=1&token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099/?a=1&token=old", t), "wss://h:9099/?a=1&token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099/?token=old", t), "wss://h:9099/?token=cdt_AbC-_09");
  expect(WithAccessToken("wss://[::1]:9099", t), "wss://[::1]:9099/?token=cdt_AbC-_09");
  expect(WithAccessToken("wss://h:9099", "a b&c"), "wss://h:9099/?token=a%20b%26c");
  expect(WithAccessToken("wss://h:9099/?xtoken=1", t), "wss://h:9099/?xtoken=1&token=cdt_AbC-_09");
  if (failures) { std::cerr << failures << " failure(s)" << std::endl; return 1; }
  return 0;
}
