#pragma once

#include <cstdint>

extern const char *lastErrMsg;
bool injectDLL(std::uint32_t pid, const char *libPath);
