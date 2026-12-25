#ifndef REDC_H
#define REDC_H

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <list>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <thread>
#include <vector>

#include <curl/curl.h>

#include <nanobind/nanobind.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/tuple.h>

#include "utils/readerwriterqueue.h"
#include "utils/unordered_dense.h"

#include "utils/curl_utils.h"

namespace nb = nanobind;
using namespace nb::literals;

using acq_gil = nb::gil_scoped_acquire;
using rel_gil = nb::gil_scoped_release;

using py_object = nb::object;
using py_bool = nb::bool_;
using py_int = nb::int_;
using py_str = nb::str;
using py_bytes = nb::bytes;
using py_tuple = nb::tuple;
using py_list = nb::list;
using py_dict = nb::dict;
using arg = nb::arg;
using string = std::string;

constexpr size_t MAX_RESPONSE_SIZE = 16 * 1024 * 1024;  // 16MB, max response size for non streamed responses
constexpr size_t UNKNOWN_BODY_INITIAL = 32 * 1024;      // first block when no Content-Length
constexpr size_t DIRECT_BODY_MIN = 64 * 1024;           // threaded backend: worth taking the GIL to skip a copy

constexpr long MAX_POLL_MS = 3600 * 1000;  // worker poll ceiling (idle)

constexpr bool isNullOrEmpty(const char *str) {
  return !str || !*str;
}

class RequestBuilder;

struct Request;

struct MimeStream {
  py_object stream;
  py_object readinto;
  Request *request{nullptr};
  curl_off_t start{-1};  // position to rewind to, or -1 when the reader cannot seek
};

struct Request {
  Request() {
    headers.reserve(1024);
  }

  // Delete copy, allow move
  Request(const Request &) = delete;
  Request &operator=(const Request &) = delete;
  Request(Request &&) = default;
  Request &operator=(Request &&) = default;

  ~Request() = default;

  py_object future;
  py_object future_set_result;
  py_object future_set_exception;
  py_object loop;
  py_object stream_callback{nb::none()};
  py_object progress_callback{nb::none()};

  py_object body_stream{nb::none()};
  py_object body_stream_readinto;
  curl_off_t body_stream_start{-1};  // same as MimeStream::start
  py_bytes raw_data;

  std::list<MimeStream> mime_streams;
  std::list<string> mime_data_store;

  bool has_stream_callback{false};
  bool has_progress_callback{false};

  std::vector<char> headers;
  CurlSlist request_headers;
  CurlMime curl_mime_;

  string post_data_buffer;

  std::vector<char> response;  // accumulation buffer (threaded backend: small or unknown length)

  std::vector<char> trailers;  // trailers arrive after the body, not with the headers
  bool saw_header_end{false};  // blank line that ends a response's headers was seen

  // Direct path: libcurl's data is written straight into the final PyBytes object
  // -> one allocation, one copy per response. The threaded backend takes the GIL
  // only to allocate it, so it does this for large bodies alone.
  py_object body_obj;
  size_t body_len{0};
  size_t body_cap{0};
  bool body_direct{false};
  bool direct_ok{false};  // asyncio backend: callbacks run with the GIL held
  py_object error_value;  // exception raised in a user callback, re-raised to the caller

  // Appends a chunk. Returns false when the response would exceed MAX_RESPONSE_SIZE.
  bool append_body(const char *data, size_t n) {
    if (body_len + n > MAX_RESPONSE_SIZE) {
      return false;
    }
    if (body_direct) {
      if (body_len + n > body_cap) {
        size_t cap = body_cap ? body_cap : 4096;
        while (cap < body_len + n) {
          cap *= 2;
        }
        acq_gil gil;
        if (!gil.is_valid()) {
          return false;
        }
        PyObject *o = body_obj.release().ptr();
        int rc = _PyBytes_Resize(&o, static_cast<Py_ssize_t>(cap));
        if (o) {
          body_obj = nb::steal<py_object>(o);
        }
        if (rc < 0) {
          nb::detail::raise_python_error();
        }
        body_cap = cap;
      }
      memcpy(PyBytes_AS_STRING(body_obj.ptr()) + body_len, data, n);
      body_len += n;
      return true;
    }
    response.insert(response.end(), data, data + n);
    body_len += n;
    return true;
  }

  // Size the destination from Content-Length (a hint: decoded bodies may exceed it).
  void reserve_body(size_t n, bool direct) {
    if (direct) {
      acq_gil gil;
      if (!gil.is_valid()) {
        return;  // interpreter shutdown, the body is not going to be read
      }
      PyObject *o = PyBytes_FromStringAndSize(nullptr, static_cast<Py_ssize_t>(n));
      if (!o) {
        nb::detail::raise_python_error();
      }
      body_obj = nb::steal<py_object>(o);
      body_cap = n;
      body_direct = true;
    } else {
      response.reserve(n);
    }
  }

  // Trim the direct buffer to the number of bytes actually received.
  void finalize_body() {
    if (body_direct && body_len != body_cap) {
      PyObject *o = body_obj.release().ptr();
      int rc = _PyBytes_Resize(&o, static_cast<Py_ssize_t>(body_len));
      if (o) {
        body_obj = nb::steal<py_object>(o);
      }
      body_cap = body_len;
      if (rc < 0) {
        nb::detail::raise_python_error();
      }
    }
  }

  std::vector<char> verbose_output;
  char errbuf[CURL_ERROR_SIZE]{0};

  CURL *easy_handle{nullptr};
  bool content_length_reserved{false};
};

struct WorkerCommand {
  CURL *easy{nullptr};
  std::unique_ptr<Request> request;
  py_object cancelled_future;
  bool resume{false};
};

// Details most callers never read. The response asks for them on first use, which
// saves building a Python object for each one on every request.
struct TransferDetails {
  string primary_ip;
  long primary_port{0};
  string local_ip;
  long local_port{0};

  curl_off_t dns_time{0};
  curl_off_t connect_time{0};
  curl_off_t tls_time{0};
  curl_off_t starttransfer_time{0};
  curl_off_t redirect_time{0};
  curl_off_t download_size{0};
  curl_off_t download_speed{0};
  curl_off_t upload_size{0};
  curl_off_t upload_speed{0};
  curl_off_t elapsed{0};
  long new_connections{0};
  curl_off_t connection_id{-1};
  curl_off_t queue_time{0};

  // Keyed by the attribute names of redc.Response.
  py_dict attributes() const;
};

struct Result {
  std::unique_ptr<Request> request;
  CURLcode curl_code;

  long response_code;
  string url;
  long http_version;
  long redirect_count;
  TransferDetails details;
  // Cancellation hands Python references back to the loop for destruction.
  py_object cancelled_future{};
};

struct SocketWatch {
  int wanted{0};           // events libcurl waits for, none while the connection is idle
  int watched{0};          // events registered on the loop
  bool connection{false};  // close_socket_callback() reports when it is closed
  bool changed{false};     // listed in changed_sockets_
};

class RedC {
 public:
  RedC(const long &read_buffer_size, const bool &persist_cookies, const long &max_total_connections,
       const long &max_host_connections, const long &max_idle_connections, const long &max_concurrent_streams,
       const long &pool_min_size, const long &pool_max_size, const bool &threaded, const py_object &default_headers);
  ~RedC();

  bool is_running();
  void close();
  void cancel(nb::handle future);
  void resume_stream(nb::handle future);
  string redc_curl_version();
  void set_ca_bundle(const py_bytes &pem);

  void set_pinned_public_key(const string &key);

  void set_client_cert(const string &cert, const string &key, const string &password);

  void require_ocsp_staple();

  void set_doh_url(const string &url);

  void set_dns_servers(const string &servers);

  void set_happy_eyeballs_delay(long milliseconds);

  void set_netrc(const string &path);

  void allow_file_urls();

  py_list get_cookies(bool netscape);
  void clear_cookies();

  py_object request(const char *method, std::string_view url, const py_object &params, const py_object &raw_data,
                    const py_object &data, const py_object &files, const py_object &headers, const py_object &cookies,
                    const char *http_version, const char *ssl_version, const char *ssl_version_max,
                    const long &timeout_ms, const long &connect_timeout_ms, const py_object &allow_redirects,
                    const char *proxy_url, const char *no_proxy, const bool &no_proxy_set, const char *interface_name,
                    const char *unix_socket, const char *ip_version, const py_object &auth, const bool &verify,
                    const char *cert, const py_object &stream_callback, const py_object &progress_callback,
                    const bool &verbose, const bool &keep_alive, const char *tls_groups, bool async_body);

  friend class RequestBuilder;
  friend int redc_tp_traverse(PyObject *, visitproc, void *);
  friend int redc_tp_clear(PyObject *);

 private:
  static int socket_callback(CURL *e, curl_socket_t s, int what, void *userp, void *socketp);
  static int open_socket_callback(void *userp, curl_socket_t s, curlsocktype purpose);
  static int close_socket_callback(void *userp, curl_socket_t s);
  static int timer_callback(CURLM *multi, long timeout_ms, void *userp);

  static size_t read_callback(char *buffer, size_t size, size_t nitems, Request *clientp);
  static size_t read_async_body(char *buffer, size_t size, size_t nitems, Request *request);
  static size_t mime_read_callback(char *buffer, size_t size, size_t nitems, void *arg);
  static int seek_callback(Request *request, curl_off_t offset, int origin);
  static int mime_seek_callback(void *arg, curl_off_t offset, int origin);
  static size_t header_callback(char *buffer, size_t size, size_t nitems, Request *clientp);
  static size_t stream_header_callback(char *buffer, size_t size, size_t nitems, Request *request);
  static size_t stream_write_callback(char *data, size_t size, size_t nmemb, Request *request);
  static size_t write_callback(char *data, size_t size, size_t nmemb, Request *clientp);
  static size_t progress_callback(Request *clientp, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal,
                                  curl_off_t ulnow);
  static int debug_callback(CURL *handle, curl_infotype type, char *data, size_t size, void *userp);

  static void share_lock_cb(CURL *handle, curl_lock_data data, curl_lock_access access, RedC *self);
  static void share_unlock_cb(CURL *handle, curl_lock_data data, RedC *self);

  void worker_loop();
  void enqueue_worker_command(WorkerCommand command);
  void drain_completed();
  void CHECK_RUNNING();

  CURL *create_handle();
  CURL *get_handle();
  void release_handle(CURL *easy);

  Result create_result(CURL *easy, CURLcode result_code, std::unique_ptr<Request> req);
  void complete_request_future(Result &res);
  void process_completed_transfers();

  void on_socket_event(int fd, int action);
  void run_socket_action(curl_socket_t s, int ev_bitmask);
  void run_socket_action_cleanup();
  void schedule_timer(long timeout_ms);
  void start_timer(long timeout_ms);
  void on_timer_event();
  void on_tick();
  void apply_socket_changes();
  void watch_socket(curl_socket_t s, SocketWatch &watch, int events);
  void forget_socket(curl_socket_t s);

  py_dict parse_cookie_string(const char *cookie_line);

  std::atomic<bool> running_{false};
  int still_running_{0};
  long buffer_size_;
  string ca_bundle_pem_;

  string pinned_public_key_;

  string client_cert_;

  string client_key_;

  string client_key_password_;

  bool require_ocsp_staple_{false};

  string doh_url_;

  string dns_servers_;

  long happy_eyeballs_delay_{-1};

  string netrc_file_;

  bool allow_file_urls_{false};

  // Cleared by ~RedC(): drain callbacks already queued on the loop become no-ops.
  std::shared_ptr<std::atomic<bool>> alive_;
  bool session_enabled_;
  long pool_max_size_;
  bool threaded_mode_;
  bool kicking_{false};
  bool deferred_zero_{false};

  py_object asyncio_;
  py_object loop_;
  py_object loop_call_soon_threadsafe_;
  py_object loop_call_soon_;
  py_object loop_create_future_;
  py_object loop_add_reader_;
  py_object loop_remove_reader_;
  py_object loop_add_writer_;
  py_object loop_remove_writer_;
  py_object loop_call_later_;
  py_object headers_cls_;

  using Clock = std::chrono::steady_clock;

  std::optional<Clock::time_point> timer_due_;  // when libcurl wants to run again
  Clock::time_point timer_at_;                  // when timer_handle_ fires
  py_object timer_handle_{nb::none()};
  py_object tick_handle_{nb::none()};  // runs libcurl on the next loop iteration
  py_object socket_event_callback_;
  py_object timer_event_callback_;
  py_object tick_callback_;
  py_object drain_callback_;

  py_object default_header_lines_;
  CurlSlist default_request_headers_;
  CURLM *multi_handle_{nullptr};
  CURLSH *share_handle_{nullptr};

  std::thread worker_thread_;
  std::mutex share_mutex_;
  std::mutex handle_pool_mutex_;
  std::mutex worker_queue_mutex_;
  moodycamel::ReaderWriterQueue<CURL *> handle_pool_;
  moodycamel::ReaderWriterQueue<WorkerCommand> queue_;
  moodycamel::ReaderWriterQueue<std::vector<Result>> result_queue_;
  std::atomic<bool> polling_{false};

  ankerl::unordered_dense::map<CURL *, std::unique_ptr<Request>> active_requests_;
  std::vector<Result> completed_batch_;
  ankerl::unordered_dense::map<curl_socket_t, SocketWatch> sockets_;
  std::vector<curl_socket_t> changed_sockets_;
};

#endif  // REDC_H
