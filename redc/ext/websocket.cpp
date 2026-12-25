#include "redc.h"
#include "request_builder.h"
#include <stdexcept>
#include <string>

namespace {
class WebSocketHandle {
 public:
  WebSocketHandle() : easy_(curl_easy_init()) {
    if (!easy_) {
      throw std::bad_alloc();
    }
  }

  ~WebSocketHandle() {
    close();
  }

  void configure(std::string_view url, const py_object &headers, const char *ca, bool verify, const char *proxy,
                 const py_object &no_proxy, long timeout_ms, long connect_timeout_ms, const py_object &ca_bundle,
                 const char *pinned_key, bool require_ocsp_staple, const char *tls_version, const char *tls_version_max,
                 const char *tls_groups, const py_object &auth, const char *client_cert, const char *client_key,
                 const char *client_key_password, const char *interface_name, const char *unix_socket,
                 const char *ip_version, const char *doh_url, const char *dns_servers, long happy_eyeballs_delay_ms,
                 const char *netrc_file) {
    RequestBuilder::set_url(easy_, url, nb::none());
    set(CURLOPT_PROTOCOLS_STR, "ws,wss");
    set(CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    set(CURLOPT_CONNECT_ONLY, 2L);
    set(CURLOPT_NOSIGNAL, 1L);
    set(CURLOPT_TIMEOUT_MS, timeout_ms);
    set(CURLOPT_CONNECTTIMEOUT_MS, connect_timeout_ms);
    set(CURLOPT_SSL_VERIFYPEER, verify ? 1L : 0L);
    set(CURLOPT_SSL_VERIFYHOST, verify ? 2L : 0L);
    set_tls_options(easy_, tls_version, tls_version_max, tls_groups);

    if (*ca) {
      set(CURLOPT_CAINFO, ca);
    }

    if (!ca_bundle.is_none()) {
      const auto pem = nb::cast<py_bytes>(ca_bundle);
      curl_blob blob{const_cast<char *>(pem.c_str()), pem.size(), CURL_BLOB_COPY};
      set(CURLOPT_CAINFO_BLOB, &blob);
    }

    if (*pinned_key) {
      set(CURLOPT_PINNEDPUBLICKEY, pinned_key);
    }

    if (require_ocsp_staple) {
      set(CURLOPT_SSL_VERIFYSTATUS, 1L);
    }

    set_client_cert(easy_, client_cert, client_key, client_key_password);
    set_network_options(easy_, interface_name, unix_socket, ip_version, doh_url, dns_servers, happy_eyeballs_delay_ms);
    RequestBuilder::set_auth(easy_, auth, netrc_file, headers);

    if (*proxy) {
      set(CURLOPT_PROXY, proxy);
    }

    if (!no_proxy.is_none()) {
      set(CURLOPT_NOPROXY, nb::cast<const char *>(no_proxy));
    }

    RequestBuilder::set_headers(easy_, headers, headers_);
    set(CURLOPT_NOPROGRESS, 0L);
    set(CURLOPT_XFERINFOFUNCTION, &WebSocketHandle::progress);
    set(CURLOPT_XFERINFODATA, this);
    set(CURLOPT_ERRORBUFFER, error_);
  }

  void connect() {
    check(curl_easy_perform(easy_));
    long status = 0;
    check(curl_easy_getinfo(easy_, CURLINFO_RESPONSE_CODE, &status));

    if (status != 101) {
      throw std::runtime_error("WebSocket upgrade failed with HTTP " + std::to_string(status));
    }
  }

  void interrupt() {
    interrupted_.store(true, std::memory_order_relaxed);
  }

  void close() {
    if (easy_) {
      curl_easy_cleanup(easy_);
      easy_ = nullptr;
    }

    std::string().swap(message_);
    std::string().swap(close_payload_);
  }

  uint64_t socket() {
    ensure_open();
    curl_socket_t fd = CURL_SOCKET_BAD;
    check(curl_easy_getinfo(easy_, CURLINFO_ACTIVESOCKET, &fd));

    if (fd == CURL_SOCKET_BAD) {
      throw std::runtime_error("WebSocket has no active socket");
    }

    return static_cast<uint64_t>(fd);
  }

  // A tuple carries a close payload, true signals the message size limit and
  // false that more is ready but the event loop should run first.
  py_object recv(size_t limit) {
    ensure_open();
    char buffer[16384];

    // Bounded, so a peer that sends endless empty or small fragments cannot block the event loop.
    for (int frames = 0; frames < 256; frames++) {
      size_t length = 0;
      const curl_ws_frame *frame = nullptr;
      CURLcode error = curl_ws_recv(easy_, buffer, sizeof(buffer), &length, &frame);

      if (error == CURLE_AGAIN) {
        return nb::none();
      }

      check(error);

      const bool final = frame->bytesleft == 0 && !(frame->flags & CURLWS_CONT);

      if (frame->flags & CURLWS_CLOSE) {
        if (!final || !close_payload_.empty()) {
          close_payload_.append(buffer, length);

          if (final) {
            return nb::make_tuple(py_bytes(close_payload_.data(), close_payload_.size()));
          }
        } else {
          return nb::make_tuple(py_bytes(buffer, length));
        }

        continue;
      }

      if (!(frame->flags & (CURLWS_TEXT | CURLWS_BINARY))) {
        continue;
      }

      if (length > limit - message_.size()) {
        return nb::bool_(true);
      }

      if (!fragmented_) {
        text_ = frame->flags & CURLWS_TEXT;

        if (final) {
          return to_message(buffer, length);
        }

        fragmented_ = true;
      }

      message_.append(buffer, length);

      if (final) {
        auto message = to_message(message_.data(), message_.size());

        if (message_.capacity() > 65536) {
          std::string().swap(message_);
        } else {
          message_.clear();
        }

        fragmented_ = false;

        return message;
      }
    }

    return nb::bool_(false);
  }

  py_object send(const py_bytes &data, size_t offset, int kind) {
    ensure_open();

    if (offset > data.size()) {
      throw std::out_of_range("WebSocket send offset");
    }

    const unsigned int flags = kind == 0 ? CURLWS_TEXT : kind == 1 ? CURLWS_BINARY : CURLWS_CLOSE;
    size_t sent = 0;
    CURLcode error = curl_ws_send(easy_, data.c_str() + offset, data.size() - offset, &sent, 0, flags);

    if (error != CURLE_AGAIN) {
      check(error);

      if (sent == data.size() - offset) {
        return nb::none();
      }
    }

    return nb::make_tuple(sent, error == CURLE_AGAIN);
  }

 private:
  template <typename T>
  void set(CURLoption option, T value) {
    check(curl_easy_setopt(easy_, option, value));
  }

  void ensure_open() const {
    if (!easy_) {
      throw std::runtime_error("WebSocket is closed");
    }
  }

  void check(CURLcode code) const {
    if (code != CURLE_OK) {
      throw std::runtime_error(error_[0] ? error_ : curl_easy_strerror(code));
    }
  }

  static int progress(void *self, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<WebSocketHandle *>(self)->interrupted_.load(std::memory_order_relaxed) ? 1 : 0;
  }

  py_object to_message(const char *payload, size_t length) const {
    if (text_) {
      return py_str(payload, length);
    }

    return py_bytes(payload, length);
  }

  std::string message_;
  std::string close_payload_;
  bool fragmented_ = false;
  bool text_ = false;
  CURL *easy_;
  CurlSlist headers_;
  std::atomic<bool> interrupted_{false};
  char error_[CURL_ERROR_SIZE]{};
};
}  // namespace

void bind_websocket(nb::module_ &m) {
  nb::class_<WebSocketHandle>(m, "_WebSocketHandle")
      .def(nb::init<>())
      .def("configure", &WebSocketHandle::configure, arg("url"), arg("headers"), arg("ca"), arg("verify"), arg("proxy"),
           arg("no_proxy").none(), arg("timeout_ms"), arg("connect_timeout_ms"), arg("ca_bundle").none(),
           arg("pinned_key"), arg("require_ocsp_staple"), arg("tls_version"), arg("tls_version_max"), arg("tls_groups"),
           arg("auth").none(), arg("client_cert"), arg("client_key"), arg("client_key_password"), arg("interface"),
           arg("unix_socket"), arg("ip_version"), arg("doh_url"), arg("dns_servers"), arg("happy_eyeballs_delay_ms"),
           arg("netrc_file"))
      .def("connect", &WebSocketHandle::connect, nb::call_guard<nb::gil_scoped_release>())
      .def("interrupt", &WebSocketHandle::interrupt)
      .def("socket", &WebSocketHandle::socket)
      .def("send", &WebSocketHandle::send)
      .def("recv", &WebSocketHandle::recv)
      .def("close", &WebSocketHandle::close, nb::call_guard<nb::gil_scoped_release>());
}
