#ifndef CURL_UTILS_H
#define CURL_UTILS_H

#include <curl/curl.h>
#include <stdexcept>

template <typename T>
inline void set_required_option(CURL *easy, CURLoption option, T value) {
  const CURLcode error = curl_easy_setopt(easy, option, value);

  if (error != CURLE_OK) {
    throw std::invalid_argument(curl_easy_strerror(error));
  }
}

void set_tls_options(CURL *easy, const char *version, const char *version_max, const char *groups);
void set_client_cert(CURL *easy, const char *cert, const char *key, const char *password);

// Where a connection goes and how its host is resolved. Empty options and a negative delay keep the defaults.
void set_network_options(CURL *easy, const char *interface_name, const char *unix_socket, const char *ip_version,
                         const char *doh_url, const char *dns_servers, long happy_eyeballs_delay_ms);

struct CurlSlist {
  curl_slist *slist = nullptr;

  CurlSlist() = default;

  ~CurlSlist() {
    if (slist) {
      curl_slist_free_all(slist);
    }
  }

  CurlSlist(const CurlSlist &) = delete;
  CurlSlist &operator=(const CurlSlist &) = delete;

  CurlSlist(CurlSlist &&other) noexcept : slist(other.slist) {
    other.slist = nullptr;
  }

  CurlSlist &operator=(CurlSlist &&other) noexcept {
    if (this != &other) {
      if (slist) {
        curl_slist_free_all(slist);
      }
      slist = other.slist;
      other.slist = nullptr;
    }
    return *this;
  }
};

struct CurlMime {
  curl_mime *mime = nullptr;

  CurlMime() = default;

  ~CurlMime() {
    if (mime) {
      curl_mime_free(mime);
    }
  }

  CurlMime(const CurlMime &) = delete;
  CurlMime &operator=(const CurlMime &) = delete;

  CurlMime(CurlMime &&other) noexcept : mime(other.mime) {
    other.mime = nullptr;
  }

  CurlMime &operator=(CurlMime &&other) noexcept {
    if (this != &other) {
      if (mime) {
        curl_mime_free(mime);
      }
      mime = other.mime;
      other.mime = nullptr;
    }
    return *this;
  }
};

class CurlGlobalInit {
 public:
  CurlGlobalInit() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
  }

  ~CurlGlobalInit() {
    curl_global_cleanup();
  }

  CurlGlobalInit(const CurlGlobalInit &) = delete;
  CurlGlobalInit &operator=(const CurlGlobalInit &) = delete;
};

#endif  // CURL_UTILS_H
