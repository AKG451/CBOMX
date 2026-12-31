#pragma once

#include <cstdlib>
#include <string>

#ifndef _WIN32
#include <sys/wait.h>
#endif

namespace cli_test {

inline int run_command(const std::string& command) {
#ifdef _WIN32
  // cmd.exe strips the outer quotes when /c receives multiple quoted arguments.
  return std::system(('"' + command + '"').c_str());
#else
  const int status = std::system(command.c_str());
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
#endif
}

inline std::string quote_arg(const std::string& argument) {
  return '"' + argument + '"';
}

inline std::string null_redirect() {
#ifdef _WIN32
  return " >NUL 2>&1";
#else
  return " >/dev/null 2>&1";
#endif
}

}  // namespace cli_test
