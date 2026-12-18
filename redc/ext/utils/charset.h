#ifndef REDC_CHARSET_H
#define REDC_CHARSET_H

#include <string_view>

namespace redc_charset {

inline bool is_space(unsigned char c) {
  return c == ' ' || c == '\t';
}

inline bool is_token(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
         std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
}

// Recognize only a media type followed by one simple charset parameter.
// Ambiguous, escaped, extended, or additional parameters use the Python fallback.
inline bool parse(std::string_view input, std::string_view &charset) {
  size_t position = 0;
  const size_t length = input.size();

  auto skip_space = [&]() {
    while (position < length && is_space(input[position])) {
      ++position;
    }
  };

  auto skip_token = [&]() {
    const size_t start = position;

    while (position < length && is_token(input[position])) {
      ++position;
    }

    return position != start;
  };

  skip_space();

  if (!skip_token() || position == length || input[position++] != '/' || !skip_token()) {
    return false;
  }

  skip_space();

  if (position == length || input[position++] != ';') {
    return false;
  }

  skip_space();

  for (char expected : std::string_view("charset")) {
    if (position == length || (static_cast<unsigned char>(input[position]) | 32) != expected) {
      return false;
    }

    ++position;
  }

  skip_space();

  if (position == length || input[position++] != '=') {
    return false;
  }

  skip_space();
  const bool quoted = position < length && input[position] == '"';

  if (quoted) {
    ++position;
  }

  const size_t start = position;

  if (!skip_token()) {
    return false;
  }

  const size_t end = position;

  if (quoted && (position == length || input[position++] != '"')) {
    return false;
  }

  skip_space();

  if (position != length) {
    return false;
  }

  charset = input.substr(start, end - start);

  return true;
}

}  // namespace redc_charset

#endif  // REDC_CHARSET_H
