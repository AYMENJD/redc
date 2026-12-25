#ifndef REQUEST_BUILDER_H
#define REQUEST_BUILDER_H

#include "redc.h"
#include <curl/curl.h>
#include <nanobind/nanobind.h>

class RequestBuilder {
 public:
  static CurlSlist build_headers(const py_object &headers);

  static void set_headers(CURL *easy, const py_object &headers, CurlSlist &curl_slist);

  static void set_cookies(CURL *easy, const py_object &cookies);

  // Without auth or an authorization header, credentials come from the netrc file if there is one.
  static void set_auth(CURL *easy, const py_object &auth, const char *netrc_file, const py_object &headers);

  static void set_url(CURL *easy, std::string_view url, const py_object &params);

  static void set_payload(CURL *easy, Request *req, const char *method, const py_object &raw_data,
                          const py_object &data, const py_object &files, bool async_body);

 private:
  static void handle_mime_content(Request *req, curl_mimepart *part, const nanobind::handle &content);
};

#endif  // REQUEST_BUILDER_H
