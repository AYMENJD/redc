#include "request_builder.h"
#include "utils/py_utils.h"
#include <algorithm>
#include <memory>
#include <new>
#include <stdexcept>
#include <string_view>

namespace nb = nanobind;
using std::string_view;

// libcurl sends these values as given, so a line break would start a new header
// and a null byte would cut the value short.
static void check_header_text(const string &value, const char *what) {
  if (value.find_first_of("\r\n\0", 0, 3) != string::npos) {
    throw std::invalid_argument(string(what) + " must not contain line breaks or null bytes");
  }
}

CurlSlist RequestBuilder::build_headers(const py_object &headers) {
  CurlSlist list;
  if (headers.is_none()) {
    return list;
  }

  for (auto handle : headers) {
    string header = get_as_string(handle);
    check_header_text(header, "headers");
    auto *appended = curl_slist_append(list.slist, header.c_str());
    if (!appended) {
      throw std::bad_alloc();
    }

    list.slist = appended;
  }

  return list;
}

void RequestBuilder::set_headers(CURL *easy, const py_object &headers, CurlSlist &curl_slist) {
  if (headers.is_none()) {
    return;
  }

  curl_slist = build_headers(headers);
  set_required_option(easy, CURLOPT_HTTPHEADER, curl_slist.slist);
}

void RequestBuilder::set_cookies(CURL *easy, const py_object &cookies) {
  if (cookies.is_none()) {
    return;
  }

  py_dict cookie_dict;
  if (!nb::try_cast(cookies, cookie_dict)) {
    throw std::invalid_argument("cookies must be a dict");
  }

  string cookie_buf;

  for (auto item : cookie_dict) {
    string k = get_as_string(item.first);
    string v = get_as_string(item.second);

    if (k.empty()) {
      continue;
    }
    if (!cookie_buf.empty()) {
      cookie_buf += "; ";
    }

    cookie_buf += k + "=" + v;
  }

  if (!cookie_buf.empty()) {
    check_header_text(cookie_buf, "cookies");
    curl_easy_setopt(easy, CURLOPT_COOKIE,
                     cookie_buf.c_str());  // curl does copy the cookie_buf
  }
}

static bool has_authorization(const py_object &headers) {
  if (headers.is_none()) {
    return false;
  }

  for (auto header : headers) {
    const string line = get_as_string(header);

    if (line.compare(0, 14, "authorization:") == 0 || line == "authorization;") {
      return true;
    }
  }

  return false;
}

void RequestBuilder::set_auth(CURL *easy, const py_object &auth, const char *netrc_file, const py_object &headers) {
  if (auth.is_none()) {
    if (!isNullOrEmpty(netrc_file) && !has_authorization(headers)) {
      set_required_option(easy, CURLOPT_NETRC, static_cast<long>(CURL_NETRC_OPTIONAL));
      set_required_option(easy, CURLOPT_NETRC_FILE, netrc_file);
    }

    return;
  }

  string token;
  py_tuple auth_tuple;

  if (nb::try_cast(auth, token)) {
    if (token.empty()) {
      return;
    }

    check_header_text(token, "auth token");
    curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_BEARER);
    curl_easy_setopt(easy, CURLOPT_XOAUTH2_BEARER, token.c_str());

  } else if (nb::try_cast(auth, auth_tuple)) {
    size_t auth_size = auth_tuple.size();

    if (auth_size < 2 || auth_size > 3) {
      throw std::invalid_argument(
          "auth tuple must be ('user', 'pass') or "
          "('user', 'pass', 'type')");
    }

    string user = get_as_string(auth_tuple[0]);
    string pass = get_as_string(auth_tuple[1]);

    check_header_text(user, "auth user");

    if (pass.find('\0') != string::npos) {
      throw std::invalid_argument("auth password must not contain null bytes");
    }

    curl_easy_setopt(easy, CURLOPT_USERNAME, user.c_str());
    curl_easy_setopt(easy, CURLOPT_PASSWORD, pass.c_str());

    long auth_code = CURLAUTH_BASIC;

    if (auth_size == 3) {
      string type_str = get_as_string(auth_tuple[2]);
      std::transform(type_str.begin(), type_str.end(), type_str.begin(),
                     [](unsigned char c) { return std::tolower(c); });

      if (type_str == "basic") {
        auth_code = CURLAUTH_BASIC;
      } else if (type_str == "digest") {
        auth_code = CURLAUTH_DIGEST;
      } else if (type_str == "digest_ie") {
        auth_code = CURLAUTH_DIGEST_IE;
      } else if (type_str == "ntlm") {
        auth_code = CURLAUTH_NTLM;
      } else if (type_str == "any") {
        auth_code = CURLAUTH_ANY;
      } else {
        throw std::invalid_argument("Unknown auth type: " + type_str);
      }
    }

    curl_easy_setopt(easy, CURLOPT_HTTPAUTH, auth_code);

  } else {
    throw std::invalid_argument("auth must be a tuple or string");
  }
}

// Calls use(text) with the UTF-8 form of a str, bytes, or any other object. None
// is empty. The text is only valid during the call.
template <typename Use>
static void with_text(nb::handle value, Use &&use) {
  if (PyUnicode_Check(value.ptr())) {
    Py_ssize_t size = 0;
    const char *text = PyUnicode_AsUTF8AndSize(value.ptr(), &size);

    if (!text) {
      nb::detail::raise_python_error();
    }

    use(string_view(text, static_cast<size_t>(size)));
  } else if (PyBytes_Check(value.ptr())) {
    use(string_view(PyBytes_AS_STRING(value.ptr()), static_cast<size_t>(PyBytes_GET_SIZE(value.ptr()))));
  } else if (value.is_none()) {
    use(string_view());
  } else {
    with_text(nb::str(value), use);
  }
}

// Calls add(name, value) for every pair in a dict, list, or tuple. A list or
// tuple value repeats the name. Returns false for other types.
template <typename Add>
static bool for_each_pair(const py_object &pairs, const char *what, Add &&add) {
  auto add_values = [&](nb::handle name, nb::handle value) {
    with_text(name, [&](string_view key) {
      if (nb::isinstance<py_list>(value) || nb::isinstance<py_tuple>(value)) {
        for (nb::handle item : nb::borrow<nb::iterable>(value)) {
          with_text(item, [&](string_view text) { add(key, text); });
        }
      } else {
        with_text(value, [&](string_view text) { add(key, text); });
      }
    });
  };

  if (nb::isinstance<py_dict>(pairs)) {
    for (auto item : nb::borrow<py_dict>(pairs)) {
      add_values(item.first, item.second);
    }

    return true;
  }

  if (!nb::isinstance<py_list>(pairs) && !nb::isinstance<py_tuple>(pairs)) {
    return false;
  }

  for (nb::handle item : nb::borrow<nb::iterable>(pairs)) {
    py_tuple pair;

    if (!nb::try_cast(item, pair) || pair.size() != 2) {
      throw std::invalid_argument(string(what) + " entries must be (name, value) pairs");
    }

    add_values(pair[0], pair[1]);
  }

  return true;
}

static void append_percent(string &out, unsigned char c) {
  constexpr char digits[] = "0123456789ABCDEF";
  const char escaped[] = {'%', digits[c >> 4], digits[c & 15]};
  out.append(escaped, sizeof(escaped));
}

// Escapes everything except the unreserved characters of RFC 3986.
static void append_component(string &out, string_view value, bool plus_for_space) {
  for (const char ch : value) {
    const auto c = static_cast<unsigned char>(ch);

    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
        c == '_' || c == '~') {
      out += ch;
    } else if (c == ' ' && plus_for_space) {
      out += '+';
    } else {
      append_percent(out, c);
    }
  }
}

static bool needs_escape(char c) {
  return c == ' ' || static_cast<unsigned char>(c) >= 0x80;
}

// Escapes only what a URL cannot carry, and keeps what is escaped already.
static void append_url_text(string &out, string_view text) {
  for (const char c : text) {
    if (needs_escape(c)) {
      append_percent(out, static_cast<unsigned char>(c));
    } else {
      out += c;
    }
  }
}

// Where the path, query, or fragment starts. The host before it stays as it is,
// since libcurl encodes international names itself.
static size_t authority_end(string_view url) {
  const size_t scheme = url.find("://");
  return std::min(url.find_first_of("/?#", scheme == string_view::npos ? 0 : scheme + 3), url.size());
}

static void append_params(string &url, const py_object &params) {
  bool first = true;

  auto separate = [&] {
    if (first) {
      first = false;

      if (url.find('?') == string::npos) {
        url += '?';
      } else if (url.back() != '?' && url.back() != '&') {
        url += '&';
      }
    } else {
      url += '&';
    }
  };

  if (PyUnicode_Check(params.ptr()) || PyBytes_Check(params.ptr())) {
    with_text(params, [&](string_view query) {
      if (query.empty()) {
        return;
      }

      if (query.find('\0') != string_view::npos) {
        throw std::invalid_argument("params must not contain null bytes");
      }

      separate();

      for (size_t hash; (hash = query.find('#')) != string_view::npos; query.remove_prefix(hash + 1)) {
        append_url_text(url, query.substr(0, hash));
        append_percent(url, '#');  // would start the fragment
      }

      append_url_text(url, query);
    });

    return;
  }

  if (!for_each_pair(params, "params", [&](string_view name, string_view value) {
        separate();
        append_component(url, name, true);
        url += '=';
        append_component(url, value, true);
      })) {
    throw nb::type_error("params must be a dict, a sequence of (name, value) pairs, str, or bytes");
  }
}

void RequestBuilder::set_url(CURL *easy, string_view url, const py_object &params) {
  if (url.find('\0') != string_view::npos) {
    throw std::invalid_argument("url must not contain null bytes");
  }

  if (params.is_none() && std::none_of(url.begin(), url.end(), needs_escape)) {
    set_required_option(easy, CURLOPT_URL, url.data());  // a Python string, so null-terminated
    return;
  }

  const size_t path = authority_end(url);
  const size_t fragment = std::min(url.find('#', path), url.size());

  string full;
  full.reserve(url.size() + 64);
  full.append(url.substr(0, path));
  append_url_text(full, url.substr(path, fragment - path));

  if (!params.is_none()) {
    append_params(full, params);
  }

  append_url_text(full, url.substr(fragment));
  set_required_option(easy, CURLOPT_URL, full.c_str());
}

struct ReaderRange {
  curl_off_t start{-1};  // -1 when the reader cannot seek
  curl_off_t size{-1};   // -1 when the size is unknown
};

// Finds what is left to read, so the body has a length and can be sent again.
static ReaderRange measure_reader(nb::handle reader) {
  ReaderRange range;

  if (!nb::hasattr(reader, "seek") || !nb::hasattr(reader, "tell") ||
      (nb::hasattr(reader, "seekable") && !nb::cast<bool>(reader.attr("seekable")()))) {
    return range;
  }

  try {
    range.start = nb::cast<curl_off_t>(reader.attr("tell")());
  } catch (nb::python_error &) {
    return range;
  }

  try {
    reader.attr("seek")(0, 2);
    range.size = std::max<curl_off_t>(nb::cast<curl_off_t>(reader.attr("tell")()) - range.start, 0);
  } catch (nb::python_error &) {
    range.size = -1;  // some readers cannot seek from the end
  }

  reader.attr("seek")(range.start);
  return range;
}

void RequestBuilder::set_payload(CURL *easy, Request *req, const char *method, const py_object &raw_data,
                                 const py_object &data, const py_object &files, bool async_body) {
  py_bytes raw_bytes;
  if (!raw_data.is_none() && nb::try_cast(raw_data, raw_bytes)) {
    req->raw_data = raw_bytes;

    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, raw_bytes.c_str());
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)raw_bytes.size());
    return;
  }

  if (!files.is_none()) {
    req->curl_mime_.mime = curl_mime_init(easy);

    if (!data.is_none() && !for_each_pair(data, "data", [&](string_view name, string_view value) {
          curl_mimepart *part = curl_mime_addpart(req->curl_mime_.mime);
          string &stored = req->mime_data_store.emplace_back(value);

          curl_mime_name(part, string(name).c_str());
          curl_mime_data(part, stored.data(), stored.size());
        })) {
      throw std::invalid_argument("data must be a dict or a sequence of (name, value) pairs when files is set");
    }

    auto add_file = [&](nb::handle field, nb::handle value) {
      string field_name = get_as_string(field);
      curl_mimepart *part = curl_mime_addpart(req->curl_mime_.mime);
      curl_mime_name(part, field_name.c_str());

      py_tuple t_file;
      string s_file;

      if (nb::try_cast(value, t_file)) {
        if (t_file.size() < 2) {
          throw std::invalid_argument("file tuples must be (filename, file[, content_type[, headers]])");
        } else {
          curl_mime_filename(part, get_as_string(t_file[0]).c_str());
          handle_mime_content(req, part, t_file[1]);

          if (t_file.size() >= 3) {
            const string content_type = get_as_string(t_file[2]);
            check_header_text(content_type, "file content type");
            curl_mime_type(part, content_type.c_str());
          }

          py_dict t_headers;

          if (t_file.size() >= 4 && nb::try_cast(t_file[3], t_headers)) {
            py_list lines;

            for (auto h : t_headers) {
              const string line = get_as_string(h.first) + ": " + get_as_string(h.second);
              lines.append(py_bytes(line.data(), line.size()));
            }

            CurlSlist part_headers = build_headers(lines);

            if (curl_mime_headers(part, part_headers.slist, 1) == CURLE_OK) {
              part_headers.slist = nullptr;  // owned by the part
            }
          }
        }
      } else if (nb::try_cast(value, s_file)) {
        if (curl_mime_filedata(part, s_file.c_str()) != CURLE_OK) {
          PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, value.ptr());
          nb::detail::raise_python_error();
        }
      } else {
        handle_mime_content(req, part, value);
        curl_mime_filename(part, field_name.c_str());
      }
    };

    py_dict dict_files;
    if (nb::try_cast(files, dict_files)) {
      for (auto item : dict_files) {
        add_file(item.first, item.second);
      }
    } else {
      if (!nb::isinstance<py_list>(files) && !nb::isinstance<py_tuple>(files)) {
        throw std::invalid_argument("files must be a dict or a sequence of (field, file) pairs");
      }

      for (nb::handle entry : nb::borrow<nb::iterable>(files)) {
        py_tuple pair;

        if (!nb::try_cast(entry, pair) || pair.size() != 2) {
          throw std::invalid_argument("files entries must be (field, file) pairs");
        }

        add_file(pair[0], pair[1]);
      }
    }
    curl_easy_setopt(easy, CURLOPT_MIMEPOST, req->curl_mime_.mime);
    return;
  }

  if (!data.is_none() && nb::hasattr(data, "readinto")) {
    req->body_stream = data;
    req->body_stream_readinto = data.attr("readinto");

    if (nb::hasattr(data, "_bind_upload_future")) {
      data.attr("_bind_upload_future")(req->future);
    }

    curl_off_t length = -1;

    if (nb::hasattr(data, "__len__")) {
      length = nb::cast<curl_off_t>(data.attr("__len__")());
    }

    if (!async_body) {
      const ReaderRange range = measure_reader(data);

      if (length < 0) {
        length = range.size;
      }

      if (range.start >= 0) {
        req->body_stream_start = range.start;
        curl_easy_setopt(easy, CURLOPT_SEEKFUNCTION, &RedC::seek_callback);
        curl_easy_setopt(easy, CURLOPT_SEEKDATA, req);
      }
    }

    if (strcmp(method, "POST") == 0) {
      // A real POST lets libcurl switch to GET after a 301, 302, or 303.
      curl_easy_setopt(easy, CURLOPT_POST, 1L);
      curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE, length);
    } else {
      curl_easy_setopt(easy, CURLOPT_UPLOAD, 1L);
      curl_easy_setopt(easy, CURLOPT_INFILESIZE_LARGE, length);
    }

    curl_easy_setopt(easy, CURLOPT_READFUNCTION, async_body ? &RedC::read_async_body : &RedC::read_callback);
    curl_easy_setopt(easy, CURLOPT_READDATA, req);
    return;
  }

  string &buf = req->post_data_buffer;

  if (!data.is_none() && for_each_pair(data, "data", [&](string_view name, string_view value) {
        if (!buf.empty()) {
          buf += '&';
        }

        append_component(buf, name, false);
        buf += '=';
        append_component(buf, value, false);
      })) {
    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, buf.data());
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(buf.size()));
    return;
  }

  if (!data.is_none()) {
    string raw = get_as_string(data);
    req->post_data_buffer = raw;
    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, req->post_data_buffer.c_str());
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(req->post_data_buffer.size()));
  }
}

void RequestBuilder::handle_mime_content(Request *req, curl_mimepart *part, const nb::handle &content) {
  string text;

  if (nb::try_cast(content, text)) {
    string &stored = req->mime_data_store.emplace_back(std::move(text));
    curl_mime_data(part, stored.data(), stored.size());

  } else if (PyObject_CheckBuffer(content.ptr())) {
    const auto bytes = nb::steal<py_bytes>(PyBytes_FromObject(content.ptr()));
    if (!bytes.is_valid()) {
      nb::detail::raise_python_error();
    }

    string &stored = req->mime_data_store.emplace_back(bytes.c_str(), bytes.size());
    curl_mime_data(part, stored.data(), stored.size());

  } else if (nb::hasattr(content, "readinto")) {
    const ReaderRange range = measure_reader(content);
    req->mime_streams.emplace_back(
        MimeStream{nb::borrow<py_object>(content), content.attr("readinto"), req, range.start});

    MimeStream *stream = &req->mime_streams.back();

    curl_mime_data_cb(part, range.size, RedC::mime_read_callback, range.start >= 0 ? RedC::mime_seek_callback : nullptr,
                      nullptr, stream);

  } else {
    throw nb::type_error("a file must be a path, bytes, or a binary file object");
  }
}
