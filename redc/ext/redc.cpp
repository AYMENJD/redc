#include "redc.h"
#include "request_builder.h"
#include "utils/charset.h"
#include "utils/curl_utils.h"
#include "utils/memoryview.h"
#include "utils/py_utils.h"
#include <cstring>
#include <iostream>
#include <new>
#include <sstream>
#include <stdexcept>
#ifndef _WIN32
#  include <unistd.h>
#endif

static CurlGlobalInit g;

static long get_http_version_bit(const char *version) {
  if (version == nullptr || version[0] == '\0') {
    return CURL_HTTP_VERSION_NONE;
  }

  switch (version[0]) {
    case '3':
      return CURL_HTTP_VERSION_3;
    case '2':
      return version[1] == '\0' ? CURL_HTTP_VERSION_2_0 : CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
    case '1':
      if (version[1] == '.' && version[2] == '1') {
        return CURL_HTTP_VERSION_1_1;
      }

      return CURL_HTTP_VERSION_1_0;
    default:
      return CURL_HTTP_VERSION_NONE;
  }
}

static long ssl_version_value(const char *version, const char *name) {
  if (version == nullptr || version[0] == '\0') {
    return CURL_SSLVERSION_DEFAULT;
  }

  switch (version[0]) {
    case 'd':
      if (version[1] == 'e' && version[2] == 'f' && version[3] == 'a' && version[4] == 'u' && version[5] == 'l' &&
          version[6] == 't' && version[7] == '\0') {
        return CURL_SSLVERSION_DEFAULT;
      }
      break;
    case '1':
      if (version[1] == '.') {
        switch (version[2]) {
          case '0':
            if (version[3] == '\0')
              return CURL_SSLVERSION_TLSv1_0;
            break;
          case '1':
            if (version[3] == '\0')
              return CURL_SSLVERSION_TLSv1_1;
            break;
          case '2':
            if (version[3] == '\0')
              return CURL_SSLVERSION_TLSv1_2;
            break;
          case '3':
            if (version[3] == '\0')
              return CURL_SSLVERSION_TLSv1_3;
            break;
        }
      }
      break;
  }

  throw std::invalid_argument(string(name) + " must be one of 'default', '1.0', '1.1', '1.2', '1.3'");
}

static long ip_resolve_value(const char *ip_version) {
  if (ip_version == nullptr || ip_version[0] == '\0') {
    return CURL_IPRESOLVE_WHATEVER;
  }

  switch (ip_version[0]) {
    case 'a':
      if (ip_version[1] == 'n' && ip_version[2] == 'y' && ip_version[3] == '\0') {
        return CURL_IPRESOLVE_WHATEVER;
      }
      break;
    case '4':
      if (ip_version[1] == '\0') {
        return CURL_IPRESOLVE_V4;
      }
      break;
    case '6':
      if (ip_version[1] == '\0') {
        return CURL_IPRESOLVE_V6;
      }
      break;
  }

  throw std::invalid_argument("ip_version must be one of 'any', '4', '6'");
}

void set_tls_options(CURL *easy, const char *version, const char *version_max, const char *groups) {
  long min_version = ssl_version_value(version, "tls_version");
  long max_version = ssl_version_value(version_max, "tls_version_max");
  if (max_version != CURL_SSLVERSION_DEFAULT) {
    max_version <<= 16;
  }

  const long ssl_bits = min_version | max_version;
  if (ssl_bits != 0) {
    set_required_option(easy, CURLOPT_SSLVERSION, ssl_bits);
  }

  if (!isNullOrEmpty(groups)) {
    set_required_option(easy, CURLOPT_SSL_EC_CURVES, groups);
  }
}

void set_client_cert(CURL *easy, const char *cert, const char *key, const char *password) {
  if (isNullOrEmpty(cert)) {
    return;
  }

  set_required_option(easy, CURLOPT_SSLCERT, cert);

  // libcurl looks for the key in the certificate file by default.
  if (!isNullOrEmpty(key)) {
    set_required_option(easy, CURLOPT_SSLKEY, key);
  }

  if (!isNullOrEmpty(password)) {
    set_required_option(easy, CURLOPT_KEYPASSWD, password);
  }
}

static const char *get_http_version_from_bit(long version) {
  switch (version) {
    case CURL_HTTP_VERSION_1_0:
      return "1";
    case CURL_HTTP_VERSION_1_1:
      return "1.1";
    case CURL_HTTP_VERSION_2_0:
      return "2";
    case CURL_HTTP_VERSION_3:
      return "3";
    default:
      return nullptr;
  }
}

RedC::RedC(const long &read_buffer_size, const bool &persist_cookies, const long &max_total_connections,
           const long &max_host_connections, const long &max_idle_connections, const long &max_concurrent_streams,
           const long &pool_min_size, const long &pool_max_size, const bool &threaded, const py_object &default_headers)
    : alive_(std::make_shared<std::atomic<bool>>(true))
    , session_enabled_(persist_cookies)
    , threaded_mode_(threaded)
    , default_header_lines_(default_headers)
    , default_request_headers_(RequestBuilder::build_headers(default_headers))
    , handle_pool_(pool_max_size)
    , queue_(pool_max_size)
    , result_queue_(64) {
  {
    acq_gil gil;
    if (!gil.is_valid()) {
      throw std::runtime_error("Python interpreter is shutting down");
    }

    asyncio_ = nb::module_::import_("asyncio");
    loop_ = asyncio_.attr("get_event_loop")();
    loop_call_soon_threadsafe_ = loop_.attr("call_soon_threadsafe");
    loop_call_soon_ = loop_.attr("call_soon");
    loop_create_future_ = loop_.attr("create_future");
    headers_cls_ = nb::module_::import_("redc.utils").attr("Headers");

    if (!threaded_mode_) {
      loop_add_reader_ = loop_.attr("add_reader");
      loop_remove_reader_ = loop_.attr("remove_reader");
      loop_add_writer_ = loop_.attr("add_writer");
      loop_remove_writer_ = loop_.attr("remove_writer");
      loop_call_later_ = loop_.attr("call_later");

      socket_event_callback_ = nb::cpp_function([this](int fd, int action) { this->on_socket_event(fd, action); });
      timer_event_callback_ = nb::cpp_function([this]() { this->on_timer_event(); });
      tick_callback_ = nb::cpp_function([this]() { this->on_tick(); });
    } else {
      drain_callback_ = nb::cpp_function([this, alive = alive_]() {
        if (alive->load(std::memory_order_acquire)) {
          this->drain_completed();
        }
      });
    }
  }

  buffer_size_ = read_buffer_size;
  multi_handle_ = curl_multi_init();
  pool_max_size_ = pool_max_size;

  active_requests_.reserve(pool_max_size);

  if (!multi_handle_) {
    throw std::runtime_error("Failed to create CURL multi handle");
  }

  curl_multi_setopt(multi_handle_, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
  curl_multi_setopt(multi_handle_, CURLMOPT_MAX_TOTAL_CONNECTIONS, max_total_connections);
  curl_multi_setopt(multi_handle_, CURLMOPT_MAX_HOST_CONNECTIONS, max_host_connections);
  curl_multi_setopt(multi_handle_, CURLMOPT_MAXCONNECTS, max_idle_connections);
  curl_multi_setopt(multi_handle_, CURLMOPT_MAX_CONCURRENT_STREAMS, max_concurrent_streams);

  if (!threaded_mode_) {
    curl_multi_setopt(multi_handle_, CURLMOPT_SOCKETFUNCTION, RedC::socket_callback);
    curl_multi_setopt(multi_handle_, CURLMOPT_SOCKETDATA, this);
    curl_multi_setopt(multi_handle_, CURLMOPT_TIMERFUNCTION, RedC::timer_callback);
    curl_multi_setopt(multi_handle_, CURLMOPT_TIMERDATA, this);
  }

  share_handle_ = curl_share_init();
  if (share_handle_) {
    curl_share_setopt(share_handle_, CURLSHOPT_LOCKFUNC, RedC::share_lock_cb);
    curl_share_setopt(share_handle_, CURLSHOPT_UNLOCKFUNC, RedC::share_unlock_cb);
    curl_share_setopt(share_handle_, CURLSHOPT_USERDATA, this);

    if (session_enabled_) {
      curl_share_setopt(share_handle_, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
    }
  } else {
    curl_multi_cleanup(multi_handle_);
    throw std::runtime_error("Failed to create CURL share handle");
  }

  try {
    for (long x = 0; x < pool_min_size; ++x) {
      handle_pool_.enqueue(create_handle());
    }

    running_ = true;

    if (threaded_mode_) {
      worker_thread_ = std::thread(&RedC::worker_loop, this);
    }
  } catch (...) {
    curl_multi_cleanup(multi_handle_);
    throw;
  }
}

RedC::~RedC() {
  // Nobody can still be awaiting a request of a client that is being destroyed
  // (those coroutines would keep the client alive). Results handed to the loop
  // from now on are dropped instead of run against a freed object.
  alive_->store(false, std::memory_order_release);
  this->close();
}

void RedC::set_ca_bundle(const py_bytes &pem) {
  ca_bundle_pem_.assign(pem.c_str(), pem.size());
}

void RedC::set_pinned_public_key(const string &key) {
  pinned_public_key_ = key;
}

void RedC::set_client_cert(const string &cert, const string &key, const string &password) {
  client_cert_ = cert;
  client_key_ = key;
  client_key_password_ = password;
}

void RedC::require_ocsp_staple() {
  require_ocsp_staple_ = true;
}

void RedC::set_doh_url(const string &url) {
  doh_url_ = url;
}

void RedC::set_dns_servers(const string &servers) {
  dns_servers_ = servers;
}

void RedC::set_happy_eyeballs_delay(long milliseconds) {
  happy_eyeballs_delay_ = milliseconds;
}

void RedC::set_netrc(const string &path) {
  netrc_file_ = path;
}

bool RedC::is_running() {
  return running_;
}

CURL *RedC::create_handle() {
  CURL *easy = curl_easy_init();
  if (!easy) {
    throw std::runtime_error("Failed to create CURL easy handle");
  }

  return easy;
}

CURL *RedC::get_handle() {
  // Handles are recycled from the worker thread and from Python threads.
  std::lock_guard<std::mutex> lock(handle_pool_mutex_);
  CURL *easy = nullptr;
  if (handle_pool_.try_dequeue(easy)) {
    curl_easy_reset(easy);
    return easy;
  }

  easy = create_handle();

  return easy;
}

void RedC::release_handle(CURL *easy) {
  std::lock_guard<std::mutex> lock(handle_pool_mutex_);
  if (handle_pool_.size_approx() >= pool_max_size_) {
    curl_easy_cleanup(easy);
    return;
  }

  handle_pool_.enqueue(easy);
}

static void cancel_handle(py_object &handle) {
  if (!handle.is_none()) {
    handle.attr("cancel")();
    handle = nb::none();
  }
}

void RedC::close() {
  {
    // Stop accepting commands before joining the worker or cleaning up curl.
    std::lock_guard<std::mutex> lock(worker_queue_mutex_);
    if (!running_.exchange(false)) {
      return;
    }
  }

  if (threaded_mode_) {
    if (worker_thread_.joinable()) {
      curl_multi_wakeup(multi_handle_);
      // On its way out the worker takes the GIL to hand over results or to
      // release the Python objects it owns. Joining while holding the GIL
      // deadlocks (or aborts at interpreter shutdown), so release it for the
      // duration of the join.
      PyThreadState *gil = PyGILState_Check() ? PyEval_SaveThread() : nullptr;
      worker_thread_.join();
      if (gil) {
        PyEval_RestoreThread(gil);
      }
    }
  } else {
    acq_gil gil;

    if (gil.is_valid()) {
      for (py_object *handle : {&timer_handle_, &tick_handle_}) {
        try {
          cancel_handle(*handle);
        } catch (...) {
        }
      }
    }

    for (auto &[easy_handle, request_ptr] : active_requests_) {
      if (gil.is_valid() && request_ptr && !request_ptr->future.is_none()) {
        try {
          request_ptr->future.attr("cancel")();
        } catch (...) {
        }
      }

      curl_multi_remove_handle(multi_handle_, easy_handle);
      curl_easy_cleanup(easy_handle);
    }

    active_requests_.clear();
  }

  if (multi_handle_) {
    curl_multi_cleanup(multi_handle_);
    multi_handle_ = nullptr;
  }

  // Nothing of this client may stay on the loop.
  while (!sockets_.empty()) {
    forget_socket(sockets_.begin()->first);
  }

  CURL *easy;
  while (handle_pool_.try_dequeue(easy)) {
    curl_easy_cleanup(easy);
  }

  if (share_handle_) {
    curl_share_cleanup(share_handle_);
    share_handle_ = nullptr;
  }
}

void RedC::share_lock_cb(CURL *handle, curl_lock_data data, curl_lock_access access, RedC *self) {
  self->share_mutex_.lock();
}

void RedC::share_unlock_cb(CURL *handle, curl_lock_data data, RedC *self) {
  self->share_mutex_.unlock();
}

py_dict RedC::parse_cookie_string(const char *cookie_line) {
  // 0: Domain (string)
  // 1: Include subdomains (boolean: TRUE/FALSE)
  // 2: Path (string)
  // 3: Secure (boolean: TRUE/FALSE)
  // 4: Expires (number: seconds since epoch)
  // 5: Name (string)
  // 6: Value (string)

  py_dict cookie;
  if (!cookie_line || !*cookie_line) {
    return cookie;
  }

  const char *fields[7] = {};
  int field_count = 0;
  const char *p = cookie_line;

  while (*p && field_count < 7) {
    fields[field_count++] = p;
    const char *tab = reinterpret_cast<const char *>(std::memchr(p, '\t', std::strlen(p)));
    if (!tab)
      break;
    p = tab + 1;
  }

  if (field_count >= 6) {
    const char *dom_start = fields[0];
    const char *dom_end = (field_count > 0) ? fields[1] - 1 : dom_start;
    cookie["domain"] = string(dom_start, dom_end - dom_start);

    cookie["include_subdomains"] = (fields[1][0] == 'T');

    const char *path_start = fields[2];
    const char *path_end = fields[3] - 1;
    cookie["path"] = string(path_start, path_end - path_start);

    cookie["secure"] = (fields[3][0] == 'T');

    const char *exp_start = fields[4];
    const char *exp_end = (field_count > 5) ? fields[5] - 1 : exp_start;
    try {
      cookie["expires"] = std::stoll(string(exp_start, exp_end - exp_start));
    } catch (...) {
      cookie["expires"] = 0;
    }

    const char *name_start = fields[5];
    const char *name_end = (field_count > 6) ? fields[6] - 1 : name_start + std::strlen(name_start);
    cookie["name"] = string(name_start, name_end - name_start);

    if (field_count > 6) {
      cookie["value"] = string(fields[6]);
    } else {
      cookie["value"] = "";
    }
  }

  return cookie;
}

py_list RedC::get_cookies(bool netscape) {
  if (!session_enabled_ || !share_handle_) {
    return nb::list();
  }

  CURL *easy = get_handle();
  struct curl_slist *cookies = nullptr;
  py_list result;

  try {
    curl_easy_setopt(easy, CURLOPT_SHARE, share_handle_);

    CURLcode res = curl_easy_getinfo(easy, CURLINFO_COOKIELIST, &cookies);
    if (res == CURLE_OK && cookies) {
      size_t n = 0;
      for (struct curl_slist *nc = cookies; nc; nc = nc->next) {
        ++n;
      }

      nb::list_builder builder(n);
      for (struct curl_slist *nc = cookies; nc; nc = nc->next) {
        if (netscape) {
          builder.put(nc->data);
        } else {
          builder.put(parse_cookie_string(nc->data));
        }
      }
      result = builder.commit();
    }

    if (cookies) {
      curl_slist_free_all(cookies);
    }
  } catch (...) {
    release_handle(easy);
    throw;
  }

  release_handle(easy);
  return result;
}

void RedC::clear_cookies() {
  if (!session_enabled_ || !share_handle_) {
    return;
  }

  CURL *easy = get_handle();

  try {
    curl_easy_setopt(easy, CURLOPT_SHARE, share_handle_);
    curl_easy_setopt(easy, CURLOPT_COOKIELIST, "ALL");
  } catch (...) {
    release_handle(easy);
    throw;
  }

  release_handle(easy);
}

// Tells the loop which events to watch a socket for.
void RedC::watch_socket(curl_socket_t s, SocketWatch &watch, int events) {
  const int added = events & ~watch.watched;
  const int removed = watch.watched & ~events;

  // Recorded first, so that a loop that fails is not asked for the same again.
  watch.watched = events;

  if (added & CURL_POLL_IN) {
    loop_add_reader_(s, socket_event_callback_, s, CURL_CSELECT_IN);
  } else if (removed & CURL_POLL_IN) {
    loop_remove_reader_(s);
  }

  if (added & CURL_POLL_OUT) {
    loop_add_writer_(s, socket_event_callback_, s, CURL_CSELECT_OUT);
  } else if (removed & CURL_POLL_OUT) {
    loop_remove_writer_(s);
  }
}

void RedC::apply_socket_changes() {
  for (const curl_socket_t s : changed_sockets_) {
    auto it = sockets_.find(s);

    if (it == sockets_.end()) {
      continue;
    }

    SocketWatch &watch = it->second;
    watch.changed = false;

    if (watch.wanted) {
      watch_socket(s, watch, watch.wanted);
    } else {
      // The connection is idle. Its next request usually comes soon and waits
      // for the same event, so do not make the loop forget the socket.
      watch_socket(s, watch, watch.watched & CURL_POLL_IN);
    }
  }

  changed_sockets_.clear();
}

int RedC::socket_callback(CURL *, curl_socket_t s, int what, void *userp, void *) {
  RedC *self = static_cast<RedC *>(userp);

  if (what == CURL_POLL_REMOVE) {
    auto it = self->sockets_.find(s);

    if (it == self->sockets_.end()) {
      return 0;
    }

    if (!it->second.connection) {
      // Such as a resolver's socket, which libcurl closes without telling us.
      self->forget_socket(s);
      return 0;
    }

    what = 0;
  }

  SocketWatch &watch = self->sockets_[s];
  watch.wanted = what;

  if (!watch.changed) {
    watch.changed = true;
    self->changed_sockets_.push_back(s);
  }

  return 0;
}

void RedC::forget_socket(curl_socket_t s) {
  auto it = sockets_.find(s);

  if (it == sockets_.end()) {
    return;
  }

  SocketWatch watch = it->second;
  sockets_.erase(it);

  if (!watch.watched) {
    return;
  }

  acq_gil gil;
  if (!gil.is_valid()) {
    return;
  }

  try {
    watch_socket(s, watch, 0);
  } catch (nb::python_error &e) {
    // A client can outlive its loop, which has dropped its sockets by then.
    if (running_) {
      e.discard_as_unraisable("RedC.forget_socket");
    }
  } catch (...) {
  }
}

int RedC::open_socket_callback(void *userp, curl_socket_t s, curlsocktype) {
  // Drop what an earlier socket with the same number may have left.
  static_cast<RedC *>(userp)->sockets_[s] = SocketWatch{0, 0, true, false};
  return CURL_SOCKOPT_OK;
}

int RedC::close_socket_callback(void *userp, curl_socket_t s) {
  static_cast<RedC *>(userp)->forget_socket(s);
#ifdef _WIN32
  return ::closesocket(s);
#else
  return ::close(s);
#endif
}

int RedC::timer_callback(CURLM *multi, long timeout_ms, void *userp) {
  RedC *self = static_cast<RedC *>(userp);
  acq_gil gil;
  if (!gil.is_valid()) {
    return 0;
  }

  try {
    if (self->kicking_ && timeout_ms == 0) {
      // curl_multi_add_handle() asks for a 0 ms timer to get a new transfer
      // started. The synchronous kick that is running right now *is* that
      // action, so do not schedule a loop tick for it. If no later callback
      // supersedes this request, a tick is still scheduled if a timer is due.
      self->deferred_zero_ = true;
      return 0;
    }

    self->deferred_zero_ = false;
    self->schedule_timer(timeout_ms);

  } catch (const std::exception &e) {
    std::cerr << "RedC Event Loop Timer Error: " << e.what() << std::endl;
  }

  return 0;
}

// One libcurl state-machine step for socket `s` (CURL_SOCKET_TIMEOUT for the
// timer), followed by syncing the selector and completing finished requests.
void RedC::run_socket_action(curl_socket_t s, int ev_bitmask) {
  int running_handles;
  curl_multi_socket_action(multi_handle_, s, ev_bitmask, &running_handles);

  apply_socket_changes();

  process_completed_transfers();

  for (auto &result : completed_batch_) {
    complete_request_future(result);
  }
  completed_batch_.clear();
}

void RedC::run_socket_action_cleanup() {
  apply_socket_changes();

  process_completed_transfers();

  for (auto &result : completed_batch_) {
    complete_request_future(result);
  }
  completed_batch_.clear();
}

void RedC::on_socket_event(int fd, int action) {
  if (!running_) {
    return;
  }

  auto it = sockets_.find(fd);

  if (it != sockets_.end() && !it->second.wanted) {
    // An idle connection got data or was closed. libcurl checks for that before
    // it uses the connection again.
    watch_socket(fd, it->second, 0);
    return;
  }

  run_socket_action(fd, action);
}

void RedC::on_tick() {
  tick_handle_ = nb::none();

  if (running_) {
    run_socket_action(CURL_SOCKET_TIMEOUT, 0);
  }
}

void RedC::on_timer_event() {
  timer_handle_ = nb::none();

  if (!running_ || !timer_due_) {
    return;
  }

  // The deadline may have moved since the timer was started.
  const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(*timer_due_ - Clock::now()).count();

  if (left > 0) {
    start_timer(left);
    return;
  }

  timer_due_.reset();
  run_socket_action(CURL_SOCKET_TIMEOUT, 0);
}

void RedC::start_timer(long timeout_ms) {
  timer_at_ = Clock::now() + std::chrono::milliseconds(timeout_ms);
  timer_handle_ = loop_call_later_(timeout_ms / 1000.0, timer_event_callback_);
}

// Follows libcurl's single timer; -1 means "no timer".
void RedC::schedule_timer(long timeout_ms) {
  if (timeout_ms == 0) {
    timer_due_.reset();

    if (tick_handle_.is_none()) {
      tick_handle_ = loop_call_soon_(tick_callback_);
    }

    return;
  }

  cancel_handle(tick_handle_);

  if (timeout_ms < 0) {
    timer_due_.reset();
    return;
  }

  timer_due_ = Clock::now() + std::chrono::milliseconds(timeout_ms);

  // Deadlines mostly move later, as each request brings its own timeout. A loop
  // timer that fires too early costs less than a new one for every request.
  if (timer_handle_.is_none() || *timer_due_ < timer_at_) {
    cancel_handle(timer_handle_);
    start_timer(timeout_ms);
  }
}

void RedC::process_completed_transfers() {
  completed_batch_.clear();
  CURLMsg *msg;
  int msgs_left;

  while ((msg = curl_multi_info_read(multi_handle_, &msgs_left))) {
    if (msg->msg == CURLMSG_DONE) {
      CURL *easy = msg->easy_handle;
      CURLcode code = msg->data.result;

      curl_multi_remove_handle(multi_handle_, easy);

      auto it = active_requests_.find(easy);
      if (it != active_requests_.end()) {
        std::unique_ptr<Request> req = std::move(it->second);
        active_requests_.erase(it);

        completed_batch_.push_back(create_result(easy, code, std::move(req)));
      }

      release_handle(easy);
    }
  }
}

Result RedC::create_result(CURL *easy, CURLcode curl_code, std::unique_ptr<Request> req) {
  long response_code = -1, http_version = 0, redirect_count = 0;
  char *url = nullptr;
  TransferDetails details;

  if (curl_code == CURLE_OK) {
    char *primary_ip = nullptr;
    char *local_ip = nullptr;

    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &response_code);
    curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_URL, &url);
    curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_version);
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_COUNT, &redirect_count);

    curl_easy_getinfo(easy, CURLINFO_PRIMARY_IP, &primary_ip);
    curl_easy_getinfo(easy, CURLINFO_PRIMARY_PORT, &details.primary_port);
    curl_easy_getinfo(easy, CURLINFO_LOCAL_IP, &local_ip);
    curl_easy_getinfo(easy, CURLINFO_LOCAL_PORT, &details.local_port);
    details.primary_ip = primary_ip ? primary_ip : "";
    details.local_ip = local_ip ? local_ip : "";

    curl_easy_getinfo(easy, CURLINFO_NAMELOOKUP_TIME_T, &details.dns_time);
    curl_easy_getinfo(easy, CURLINFO_CONNECT_TIME_T, &details.connect_time);
    curl_easy_getinfo(easy, CURLINFO_APPCONNECT_TIME_T, &details.tls_time);
    curl_easy_getinfo(easy, CURLINFO_STARTTRANSFER_TIME_T, &details.starttransfer_time);
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_TIME_T, &details.redirect_time);
    curl_easy_getinfo(easy, CURLINFO_SIZE_DOWNLOAD_T, &details.download_size);
    curl_easy_getinfo(easy, CURLINFO_SPEED_DOWNLOAD_T, &details.download_speed);
    curl_easy_getinfo(easy, CURLINFO_SIZE_UPLOAD_T, &details.upload_size);
    curl_easy_getinfo(easy, CURLINFO_SPEED_UPLOAD_T, &details.upload_speed);
    curl_easy_getinfo(easy, CURLINFO_TOTAL_TIME_T, &details.elapsed);
  }

  curl_easy_getinfo(easy, CURLINFO_NUM_CONNECTS, &details.new_connections);
  curl_easy_getinfo(easy, CURLINFO_CONN_ID, &details.connection_id);
  curl_easy_getinfo(easy, CURLINFO_QUEUE_TIME_T, &details.queue_time);

  return Result{
      std::move(req), curl_code, response_code, string(url ? url : ""), http_version, redirect_count,
      std::move(details), {},
  };
}

// ---- fast header parsing ---------------------------------------------------
// Byte classes mirroring Python's str.splitlines() / str.strip() for latin-1
// text, so the fast parser is a drop-in for Headers.parse_last_header().
static inline bool py_is_space(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == 0x85 || c == 0xA0;
}
static inline bool py_is_linebreak(unsigned char c) {
  return c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == 0x1C || c == 0x1D || c == 0x1E || c == 0x85;
}
static inline bool is_non_combinable(const char *k, size_t n) {
  switch (n) {
    case 10:
      return memcmp(k, "set-cookie", 10) == 0;
    case 16:
      return memcmp(k, "www-authenticate", 16) == 0;
    case 18:
      return memcmp(k, "proxy-authenticate", 18) == 0;
  }
  return false;
}

// str.strip() over a latin-1 range -> [vs, ve)
static inline void py_strip(const char *vs, const char *ve, const char *&outs, const char *&oute) {
  while (vs < ve && py_is_space(static_cast<unsigned char>(vs[0])))
    ++vs;
  while (ve > vs && py_is_space(static_cast<unsigned char>(ve[-1])))
    --ve;
  outs = vs;
  oute = ve;
}

// int(parts[1]) with Python's "ValueError -> 0" semantics (sign, digits,
// spaces)
static long py_int_or_zero(const char *p, const char *end) {
  while (p < end && py_is_space(static_cast<unsigned char>(*p)))
    ++p;
  bool neg = false;
  if (p < end && (*p == '+' || *p == '-')) {
    neg = (*p == '-');
    ++p;
  }
  if (p >= end || *p < '0' || *p > '9')
    return 0;
  unsigned long v = 0;
  while (p < end && *p >= '0' && *p <= '9') {
    v = v * 10 + static_cast<unsigned long>(*p - '0');
    ++p;
  }
  while (p < end && py_is_space(static_cast<unsigned char>(*p)))
    ++p;
  if (p != end)
    return 0;
  return neg ? -static_cast<long>(v) : static_cast<long>(v);
}

static py_str latin1_str(const char *p, size_t n) {
  PyObject *s = PyUnicode_DecodeLatin1(p, static_cast<Py_ssize_t>(n), nullptr);
  if (!s)
    nb::detail::raise_python_error();
  return nb::steal<py_str>(s);
}

// Lowercased, interned header name. ASCII is handled without a decoder pass;
// non-ASCII names (invalid on the wire, but latin-1 decodable) go through
// str.lower().
static py_str make_lower_key(const char *p, size_t n) {
  bool is_ascii = true;
  for (size_t i = 0; i < n; ++i) {
    if (static_cast<unsigned char>(p[i]) >= 0x80) {
      is_ascii = false;
      break;
    }
  }
  if (!is_ascii)
    return nb::cast<py_str>(latin1_str(p, n).attr("lower")());

  char stack_buf[256];
  std::vector<char> big;
  char *buf = stack_buf;
  if (n > sizeof(stack_buf)) {
    big.resize(n);
    buf = big.data();
  }
  for (size_t i = 0; i < n; ++i) {
    unsigned char c = static_cast<unsigned char>(p[i]);
    buf[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? c + 32 : c);
  }

  // intern the raw object first (the call may swap it for an existing interned
  // string and manages refcounts on its single strong reference), then adopt
  // it.
  PyObject *kp = PyUnicode_DecodeLatin1(buf, static_cast<Py_ssize_t>(n), nullptr);
  if (!kp)
    nb::detail::raise_python_error();
  PyUnicode_InternInPlace(&kp);
  return nb::steal<py_str>(kp);
}

// Parse the last non-blank header block exactly like
// Headers.parse_last_header() and return it as a `Headers` instance filled at C
// level (keys lowercased and interned, duplicates joined with ", ",
// non-combinable headers collected in a list).
static py_object build_headers(nb::handle headers_cls, const char *data, size_t len, py_str &http_version,
                               long &status_code) {
  http_version = py_str("");
  status_code = 0;

  // locate the last non-blank block (blocks are separated by "\r\n\r\n")
  size_t best_start = 0, best_len = 0;
  bool found = false;
  {
    static const char sep4[4] = {'\r', '\n', '\r', '\n'};
    size_t start = 0;
    while (true) {
      const char *p = data + start;
      const char *end = data + len;
      const char *sep = std::search(p, end, sep4, sep4 + 4);
      // std::search returns `end` when nothing is found (also for an empty
      // range)
      size_t blen = static_cast<size_t>(sep - p);
      bool nonblank = false;
      for (size_t i = 0; i < blen; ++i) {
        if (!py_is_space(static_cast<unsigned char>(p[i]))) {
          nonblank = true;
          break;
        }
      }
      if (nonblank) {
        best_start = start;
        best_len = blen;
        found = true;
      }
      if (sep == end)
        break;
      start = start + blen + 4;
    }
  }

  // A dict subclass instance without __init__ (Headers.__init__ only calls
  // update()).
  PyObject *h = PyDict_Type.tp_new(reinterpret_cast<PyTypeObject *>(headers_cls.ptr()), nullptr, nullptr);
  if (!h)
    nb::detail::raise_python_error();
  py_object headers = nb::steal<py_object>(h);
  if (!found)
    return headers;

  PyObject *dict = h;
  const py_str comma(", ");

  const char *p = data + best_start;
  const char *end = p + best_len;
  bool first = true;

  while (p < end) {
    const char *ls = p;
    while (p < end && !py_is_linebreak(static_cast<unsigned char>(*p)))
      ++p;
    const char *le = p;
    if (p < end) {
      if (*p == '\r' && (p + 1) < end && p[1] == '\n')
        p += 2;
      else
        ++p;
    }

    if (first) {
      first = false;
      // status line: "HTTP/1.1 200 OK" -> parts = split(" ", 2)
      const char *sp = static_cast<const char *>(memchr(ls, ' ', le - ls));
      const char *ver_end = sp ? sp : le;
      // parts[0].replace("HTTP/", "")
      string ver;
      ver.reserve(ver_end - ls);
      for (const char *q = ls; q < ver_end;) {
        if (ver_end - q >= 5 && memcmp(q, "HTTP/", 5) == 0) {
          q += 5;
        } else {
          ver.push_back(*q);
          ++q;
        }
      }
      http_version = latin1_str(ver.data(), ver.size());
      if (sp) {
        // parts = status_line.split(" ", 2) -> int(parts[1]) is the 2nd token
        // only
        const char *tok_end = static_cast<const char *>(memchr(sp + 1, ' ', static_cast<size_t>(le - (sp + 1))));
        status_code = py_int_or_zero(sp + 1, tok_end ? tok_end : le);
      }
      continue;
    }

    const char *colon = static_cast<const char *>(memchr(ls, ':', le - ls));
    if (!colon)
      continue;

    py_str key = make_lower_key(ls, static_cast<size_t>(colon - ls));
    const char *vs = nullptr;
    const char *ve = nullptr;
    py_strip(colon + 1, le, vs, ve);
    py_str val = latin1_str(vs, static_cast<size_t>(ve - vs));

    PyObject *prev = PyDict_GetItemWithError(dict, key.ptr());
    if (!prev) {
      if (PyErr_Occurred())
        nb::detail::raise_python_error();
      if (PyDict_SetItem(dict, key.ptr(), val.ptr()) < 0)
        nb::detail::raise_python_error();
    } else if (is_non_combinable(PyUnicode_AsUTF8(key.ptr()), static_cast<size_t>(PyUnicode_GET_LENGTH(key.ptr())))) {
      if (PyList_Check(prev)) {
        if (PyList_Append(prev, val.ptr()) < 0)
          nb::detail::raise_python_error();
      } else {
        PyObject *l = PyList_New(2);
        if (!l)
          nb::detail::raise_python_error();
        Py_INCREF(prev);
        PyList_SetItem(l, 0, prev);
        Py_INCREF(val.ptr());
        PyList_SetItem(l, 1, val.ptr());
        int rc = PyDict_SetItem(dict, key.ptr(), l);
        Py_DECREF(l);
        if (rc < 0)
          nb::detail::raise_python_error();
      }
    } else {
      PyObject *a = PyUnicode_Concat(prev, comma.ptr());
      PyObject *joined = a ? PyUnicode_Concat(a, val.ptr()) : nullptr;
      Py_XDECREF(a);
      if (!joined)
        nb::detail::raise_python_error();
      int rc = PyDict_SetItem(dict, key.ptr(), joined);
      Py_DECREF(joined);
      if (rc < 0)
        nb::detail::raise_python_error();
    }
  }

  return headers;
}

py_dict TransferDetails::attributes() const {
  py_dict d;
  d["primary_ip"] = primary_ip;
  d["primary_port"] = primary_port;
  d["local_ip"] = local_ip;
  d["local_port"] = local_port;
  d["new_connections"] = new_connections;
  d["connection_id"] = connection_id;
  d["queue_time_us"] = queue_time;
  d["dns_time_us"] = dns_time;
  d["connect_time_us"] = connect_time;
  d["tls_time_us"] = tls_time >= connect_time && tls_time ? tls_time - connect_time : 0;
  d["first_byte_time_us"] = starttransfer_time;
  d["redirect_time_us"] = redirect_time;
  d["download_size"] = download_size;
  d["download_speed"] = download_speed;
  d["upload_size"] = upload_size;
  d["upload_speed"] = upload_speed;
  d["elapsed_us"] = elapsed;
  return d;
}

// Positional arguments of redc.Response.
static py_tuple make_result_tuple(Result &r, nb::handle headers_cls) {
  const bool success = (r.curl_code == CURLE_OK);

  const int status_code = success ? r.response_code : -1;

  // raw header bytes are only needed to rebuild the redirect chain
  const py_bytes headers =
      r.redirect_count > 0 ? py_bytes(r.request->headers.data(), r.request->headers.size()) : py_bytes("");

  r.request->finalize_body();
  const py_bytes body = r.request->body_direct ? nb::borrow<py_bytes>(r.request->body_obj)
                                               : py_bytes(r.request->response.data(), r.request->response.size());

  const py_str curl_error =
      success ? py_str("") : py_str(r.request->errbuf[0] ? r.request->errbuf : curl_easy_strerror(r.curl_code));

  const auto verbose_out = py_bytes(r.request->verbose_output.data(), r.request->verbose_output.size());

  // Final header block, parsed in C into a Headers instance.
  py_str status_http_version("");
  long status_code_from_headers = 0;
  py_object parsed = nb::none();
  if (!r.request->headers.empty()) {
    parsed = build_headers(headers_cls, r.request->headers.data(), r.request->headers.size(), status_http_version,
                           status_code_from_headers);
  }

  return nb::make_tuple(status_code, headers, body, r.url, get_http_version_from_bit(r.http_version), r.redirect_count,
                        static_cast<int>(r.curl_code), curl_error, verbose_out, parsed, status_http_version,
                        status_code_from_headers,
                        py_bytes(r.request->trailers.data(), r.request->trailers.size()), std::move(r.details));
}

static void set_future_exception(Request &request, nb::handle exc) {
  try {
    request.future_set_exception(exc);
  } catch (nb::python_error &e) {
    e.discard_as_unraisable("RedC.complete_request_future");
  } catch (const std::exception &e) {
    std::cerr << "RedC complete_request_future: " << e.what() << std::endl;
  }
}

// Py_IsFinalizing() is public only since Python 3.13.
static inline bool interpreter_is_finalizing() {
#if PY_VERSION_HEX >= 0x030D0000
  return Py_IsFinalizing();
#else
  return _Py_IsFinalizing();
#endif
}

void RedC::complete_request_future(Result &req) {
  if (req.cancelled_future.is_valid() || req.request->future.is_none() ||
      nb::cast<bool>(req.request->future.attr("done")())) {
    return;
  }

  if (req.request->error_value.is_valid()) {
    // A user callback raised: surface the original exception.
    set_future_exception(*req.request, req.request->error_value);
    return;
  }

  try {
    auto result = make_result_tuple(req, headers_cls_);
    req.request->future_set_result(std::move(result));
  } catch (nb::python_error &e) {
    py_object exc = nb::borrow(e.value());
    e.restore();
    PyErr_Clear();
    set_future_exception(*req.request, exc);
  } catch (const std::exception &e) {
    py_object exc = nb::steal(PyObject_CallFunction(PyExc_RuntimeError, "s", e.what()));
    set_future_exception(*req.request, exc);
  } catch (...) {
    py_object exc =
        nb::steal(PyObject_CallFunction(PyExc_RuntimeError, "s", "unknown error while completing the request"));
    set_future_exception(*req.request, exc);
  }
}

// Switch methods as each redirect status asks. Without this libcurl repeats the
// custom method after it has already dropped the body.
#if LIBCURL_VERSION_NUM >= 0x081000
constexpr long FOLLOW_REDIRECTS = CURLFOLLOW_OBEYCODE;
#else
constexpr long FOLLOW_REDIRECTS = 1L;
#endif

py_object RedC::request(const char *method, std::string_view url, const py_object &params, const py_object &raw_data,
                        const py_object &data, const py_object &files, const py_object &headers,
                        const py_object &cookies, const char *http_version, const char *ssl_version,
                        const char *ssl_version_max, const long &timeout_ms, const long &connect_timeout_ms,
                        const py_object &allow_redirects, const char *proxy_url, const char *no_proxy,
                        const bool &no_proxy_set, const char *interface_name, const char *unix_socket,
                        const char *ip_version, const py_object &auth, const bool &verify, const char *cert,
                        const py_object &stream_callback, const py_object &progress_callback, const bool &verbose,
                        const bool &keep_alive, const char *tls_groups, bool async_body) {
  std::unique_lock<std::mutex> worker_lock(worker_queue_mutex_, std::defer_lock);
  if (threaded_mode_) {
    worker_lock.lock();
  }
  CHECK_RUNNING();

  if (isNullOrEmpty(method) || url.empty()) {
    throw std::invalid_argument("method or url must be non-empty");
  }

  CURL *easy = get_handle();
  bool handed_off = false;  // easy handle is owned by the multi/active map now
  bool will_kick = false;   // asyncio backend: start this transfer right now
  py_object result_future;

  const bool is_nobody = strcmp(method, "HEAD") == 0;
  const bool pull_stream = !stream_callback.is_none() && !PyCallable_Check(stream_callback.ptr());

  try {
    curl_easy_setopt(easy, CURLOPT_SHARE, share_handle_);
    RequestBuilder::set_url(easy, url, params);

    set_required_option(easy, CURLOPT_PROTOCOLS_STR, pull_stream ? "http,https" : "http,https,file");
    set_required_option(easy, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");

    set_required_option(easy, CURLOPT_CUSTOMREQUEST, method);
    const long http_version_bit = get_http_version_bit(http_version);
    const CURLcode http_version_error = curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, http_version_bit);

    if (http_version_error && http_version_bit == CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE) {
      throw std::invalid_argument(curl_easy_strerror(http_version_error));
    }

    set_tls_options(easy, ssl_version, ssl_version_max, tls_groups);

    if (keep_alive) {
      curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 1L);
      curl_easy_setopt(easy, CURLOPT_TCP_KEEPINTVL, 30L);
    } else {
      curl_easy_setopt(easy, CURLOPT_FORBID_REUSE, 1L);
      curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 0L);
    }
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);

    if (!threaded_mode_) {
      curl_easy_setopt(easy, CURLOPT_SOCKOPTFUNCTION, &RedC::open_socket_callback);
      curl_easy_setopt(easy, CURLOPT_SOCKOPTDATA, this);
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETFUNCTION, &RedC::close_socket_callback);
      curl_easy_setopt(easy, CURLOPT_CLOSESOCKETDATA, this);
    }

    if (happy_eyeballs_delay_ >= 0) {
      CURLcode error = curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, happy_eyeballs_delay_);

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    curl_easy_setopt(easy, CURLOPT_PIPEWAIT, 1L);
    curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(easy, CURLOPT_BUFFERSIZE, buffer_size_);

    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, &RedC::header_callback);

    // Reject an oversized body from its Content-Length before downloading it
    // (libcurl exempts HEAD itself). The write callback still enforces the
    // limit when the length is unknown.
    if (stream_callback.is_none()) {
      curl_easy_setopt(easy, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)MAX_RESPONSE_SIZE);
    }

    if (session_enabled_) {
      curl_easy_setopt(easy, CURLOPT_COOKIEFILE, "");
    }

    if (connect_timeout_ms > 0) {
      curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, connect_timeout_ms);
    }

    if (is_nobody) {
      curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
    } else {
      curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &RedC::write_callback);
    }

    if (pull_stream) {
      curl_easy_setopt(easy, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
      curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, &RedC::stream_header_callback);

      if (!is_nobody) {
        curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &RedC::stream_write_callback);
      }
    }

    if (!allow_redirects.is_none()) {
      bool follow;
      long max_redirs;

      if (nb::try_cast(allow_redirects, follow)) {
        set_required_option(easy, CURLOPT_FOLLOWLOCATION, follow ? FOLLOW_REDIRECTS : 0L);
        set_required_option(easy, CURLOPT_MAXREDIRS, follow ? 30L : 0L);
      } else if (nb::try_cast(allow_redirects, max_redirs)) {
        if (max_redirs > 0) {
          set_required_option(easy, CURLOPT_FOLLOWLOCATION, FOLLOW_REDIRECTS);
          set_required_option(easy, CURLOPT_MAXREDIRS, max_redirs);
        } else {
          set_required_option(easy, CURLOPT_FOLLOWLOCATION, 0L);
        }
      } else {
        throw std::invalid_argument("allow_redirects must be bool or int");
      }
    }

    // Only POST becomes GET on 301 and 302. Other methods are sent again.
    if (strcmp(method, "POST") != 0) {
      set_required_option(easy, CURLOPT_POSTREDIR, static_cast<long>(CURL_REDIR_POST_301 | CURL_REDIR_POST_302));
    }

    if (!isNullOrEmpty(proxy_url)) {
      curl_easy_setopt(easy, CURLOPT_PROXY, proxy_url);
    }
    if (no_proxy_set) {
      curl_easy_setopt(easy, CURLOPT_NOPROXY, no_proxy != nullptr ? no_proxy : "");
    }
    if (!isNullOrEmpty(interface_name)) {
      curl_easy_setopt(easy, CURLOPT_INTERFACE, interface_name);
    }
    if (!isNullOrEmpty(unix_socket)) {
      curl_easy_setopt(easy, CURLOPT_UNIX_SOCKET_PATH, unix_socket);
    }

    if (!doh_url_.empty()) {
      CURLcode error = curl_easy_setopt(easy, CURLOPT_DOH_URL, doh_url_.c_str());

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    if (!dns_servers_.empty()) {
      CURLcode error = curl_easy_setopt(easy, CURLOPT_DNS_SERVERS, dns_servers_.c_str());

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    curl_easy_setopt(easy, CURLOPT_IPRESOLVE, ip_resolve_value(ip_version));

    if (!isNullOrEmpty(cert)) {
      set_required_option(easy, CURLOPT_CAINFO, cert);
    }

    if (isNullOrEmpty(cert) && !ca_bundle_pem_.empty()) {
      curl_blob blob{ca_bundle_pem_.data(), ca_bundle_pem_.size(), CURL_BLOB_COPY};
      CURLcode error = curl_easy_setopt(easy, CURLOPT_CAINFO_BLOB, &blob);

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    if (require_ocsp_staple_) {
      if (!verify) {
        throw std::invalid_argument("require_ocsp_staple needs certificate verification");
      }

      CURLcode error = curl_easy_setopt(easy, CURLOPT_SSL_VERIFYSTATUS, 1L);

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    if (!verify) {
      set_required_option(easy, CURLOPT_SSL_VERIFYPEER, 0L);
      set_required_option(easy, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    if (!client_cert_.empty()) {
      ::set_client_cert(easy, client_cert_.c_str(), client_key_.c_str(), client_key_password_.c_str());
    }

    if (!pinned_public_key_.empty()) {
      CURLcode error = curl_easy_setopt(easy, CURLOPT_PINNEDPUBLICKEY, pinned_public_key_.c_str());

      if (error) {
        throw std::invalid_argument(curl_easy_strerror(error));
      }
    }

    RequestBuilder::set_cookies(easy, cookies);

    if (!netrc_file_.empty() && auth.is_none()) {
      bool explicit_authorization = false;

      if (!headers.is_none()) {
        for (auto header : headers) {
          const string line = get_as_string(header);

          if (line.compare(0, 14, "authorization:") == 0 || line == "authorization;") {
            explicit_authorization = true;
            break;
          }
        }
      }

      if (!explicit_authorization) {
        CURLcode error = curl_easy_setopt(easy, CURLOPT_NETRC, static_cast<long>(CURL_NETRC_OPTIONAL));

        if (!error) {
          error = curl_easy_setopt(easy, CURLOPT_NETRC_FILE, netrc_file_.c_str());
        }

        if (error) {
          throw std::invalid_argument(curl_easy_strerror(error));
        }
      }
    }

    RequestBuilder::set_auth(easy, auth);

    py_object future{loop_create_future_()};

    if (pull_stream) {
      stream_callback.attr("future") = future;
    }

    auto req = std::make_unique<Request>();
    req->direct_ok = !threaded_mode_;
    req->easy_handle = easy;
    req->future = future;
    req->future_set_result = future.attr("set_result");
    req->future_set_exception = future.attr("set_exception");
    req->loop = loop_;
    req->stream_callback = stream_callback;
    req->progress_callback = progress_callback;
    req->has_stream_callback = !stream_callback.is_none() && !is_nobody;
    req->has_progress_callback = !progress_callback.is_none() && !is_nobody;

    curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, req->errbuf);

    if (verbose) {
      curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
      curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, &RedC::debug_callback);
      curl_easy_setopt(easy, CURLOPT_DEBUGDATA, req.get());
    }

    if (default_request_headers_.slist && headers.is(default_header_lines_)) {
      set_required_option(easy, CURLOPT_HTTPHEADER, default_request_headers_.slist);
    } else {
      RequestBuilder::set_headers(easy, headers, req->request_headers);
    }

    RequestBuilder::set_payload(easy, req.get(), method, raw_data, data, files, async_body);

    curl_easy_setopt(easy, CURLOPT_HEADERDATA, req.get());

    if (!is_nobody) {
      curl_easy_setopt(easy, CURLOPT_WRITEDATA, req.get());

      if (req->has_progress_callback) {
        curl_easy_setopt(easy, CURLOPT_XFERINFODATA, req.get());
        curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, &RedC::progress_callback);
      } else {
        curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 1L);
      }
    }

    if (threaded_mode_) {
      enqueue_worker_command({easy, std::move(req), {}});
      handed_off = true;
    } else {
      // A synchronous kick is only cheap while no other transfer is in flight:
      // curl_multi_socket_action(TIMEOUT) walks the multi handle, so under
      // concurrency the coalescing timer tick (one pass per loop iteration for
      // every newly added request) beats one kick per request.
      will_kick = active_requests_.empty();
      kicking_ = true;  // defer the "run now" timer add_handle() is about to ask for
      CURLMcode mcurl_code = curl_multi_add_handle(multi_handle_, easy);
      kicking_ = false;
      if (mcurl_code != CURLM_OK) {
        deferred_zero_ = false;
        const char *err = curl_multi_strerror(mcurl_code);
        throw std::runtime_error(string("CURLM error: ") + (err ? err : "unknown"));
      }

      active_requests_.emplace(easy, std::move(req));
      handed_off = true;

      // With an existing transfer, let one scheduled timer start newly queued
      // work even when the existing connection has no socket activity.
      if (!will_kick && deferred_zero_) {
        deferred_zero_ = false;
        schedule_timer(0);
      }
    }

    result_future = std::move(future);
  } catch (...) {
    kicking_ = false;
    deferred_zero_ = false;
    if (!handed_off) {
      release_handle(easy);
    }
    throw;
  }

  if (will_kick) {
    // Multi handle was idle: start the transfer right away instead of waiting
    // for a zero-delay timer tick on the next loop iteration.
    try {
      int running;
      kicking_ = true;
      curl_multi_socket_action(multi_handle_, CURL_SOCKET_TIMEOUT, 0, &running);
      kicking_ = false;

      run_socket_action_cleanup();

      if (deferred_zero_) {
        // libcurl only re-invokes the timer callback when the multi-wide next
        // deadline changes, so under concurrency nothing may supersede the
        // deferred request. The kick was the "run now" action; re-arm a tick
        // only if libcurl still reports a *due* timer.
        deferred_zero_ = false;
        long due_ms = -1;
        curl_multi_timeout(multi_handle_, &due_ms);
        if (due_ms == 0) {
          schedule_timer(0);
        }
      }
    } catch (...) {
      kicking_ = false;
      deferred_zero_ = false;
      // The handle we just added: make sure it neither hangs nor leaks.
      auto it = active_requests_.find(easy);
      if (it != active_requests_.end()) {
        py_object fut = it->second->future;
        curl_multi_remove_handle(multi_handle_, easy);
        active_requests_.erase(it);
        release_handle(easy);
        try {
          if (!fut.is_none())
            fut.attr("cancel")();
        } catch (...) {
        }
      }
      throw;
    }
  }

  return result_future;
}

// The caller holds worker_queue_mutex_ until the command is queued and the worker is woken.
void RedC::enqueue_worker_command(WorkerCommand command) {
  if (!queue_.enqueue(std::move(command))) {
    throw std::bad_alloc();
  }
  if (polling_.exchange(false, std::memory_order_acq_rel)) {
    curl_multi_wakeup(multi_handle_);
  }
}

void RedC::cancel(nb::handle future) {
  if (threaded_mode_) {
    std::lock_guard<std::mutex> lock(worker_queue_mutex_);
    if (running_) {
      // Keep the future alive until the worker has looked up its exact transfer.
      enqueue_worker_command({nullptr, nullptr, nb::borrow(future)});
    }
    return;
  }

  if (!running_) {
    return;
  }
  auto it = std::find_if(active_requests_.begin(), active_requests_.end(),
                         [future](const auto &entry) { return entry.second->future.is(future); });
  if (it != active_requests_.end()) {
    CURL *easy = it->first;
    curl_multi_remove_handle(multi_handle_, easy);
    active_requests_.erase(it);
    release_handle(easy);
    apply_socket_changes();
  }
}

void RedC::resume_stream(nb::handle future) {
  if (threaded_mode_) {
    std::lock_guard<std::mutex> lock(worker_queue_mutex_);

    if (running_) {
      enqueue_worker_command({nullptr, nullptr, nb::borrow(future), true});
    }

    return;
  }

  auto it = std::find_if(active_requests_.begin(), active_requests_.end(),
                         [future](const auto &entry) { return entry.second->future.is(future); });

  if (it == active_requests_.end()) {
    return;
  }

  CURL *easy = it->first;
  CURLcode error = curl_easy_pause(easy, CURLPAUSE_CONT);

  if (error) {
    auto result = create_result(easy, error, std::move(it->second));
    active_requests_.erase(it);
    curl_multi_remove_handle(multi_handle_, easy);
    release_handle(easy);
    complete_request_future(result);
  }

  run_socket_action_cleanup();
}

// Runs on the worker thread. Completed transfers are handed to the event loop
// through result_queue_ + one pre-bound callback (no per-batch closure).
void RedC::worker_loop() {
  ankerl::unordered_dense::map<CURL *, std::unique_ptr<Request>> active;
  active.reserve(pool_max_size_);
  std::vector<Result> completed_batch;

  // Interpreter is shutting down: Python references can no longer be released
  // safely, and destroying them without the GIL crashes. Leak them instead; the
  // process is exiting anyway.
  auto abandon = [&](Request *req) {
    if (!req) {
      return;
    }
    auto keep = [](py_object &o) {
      (void)o.release();
    };
    keep(req->future);
    keep(req->future_set_result);
    keep(req->future_set_exception);
    keep(req->loop);
    keep(req->stream_callback);
    keep(req->progress_callback);
    keep(req->body_stream);
    keep(req->body_stream_readinto);
    keep(req->raw_data);
    keep(req->body_obj);
    keep(req->error_value);
    for (auto &ms : req->mime_streams) {
      keep(ms.stream);
      keep(ms.readinto);
    }
  };

  // Move finished transfers into completed_batch. Pure C++ state, no GIL
  // needed.
  auto collect = [&]() {
    bool any = false;
    CURLMsg *msg;
    int msgs_left;
    while ((msg = curl_multi_info_read(multi_handle_, &msgs_left))) {
      if (msg->msg == CURLMSG_DONE) {
        CURL *easy = msg->easy_handle;
        CURLcode curl_code = msg->data.result;
        curl_multi_remove_handle(multi_handle_, easy);

        auto it = active.find(easy);
        if (it != active.end()) {
          completed_batch.push_back(create_result(easy, curl_code, std::move(it->second)));
          active.erase(it);
        }
        release_handle(easy);
        any = true;
      }
    }
    return any;
  };

  // Schedule completion of the batch on the event loop.
  auto deliver = [&]() {
    if (completed_batch.empty()) {
      return;
    }

    if (interpreter_is_finalizing()) {
      for (auto &r : completed_batch) {
        abandon(r.request.get());
        (void)r.cancelled_future.release();
      }
      completed_batch.clear();
      return;
    }

    acq_gil gil;
    if (!gil.is_valid()) {
      for (auto &r : completed_batch) {
        abandon(r.request.get());
        (void)r.cancelled_future.release();
      }
      completed_batch.clear();
      return;
    }

    result_queue_.enqueue(std::move(completed_batch));
    completed_batch.clear();
    try {
      loop_call_soon_threadsafe_(drain_callback_);
    } catch (...) {
    }
  };

  while (running_) {
    WorkerCommand pending;
    bool added_any = false;

    while (running_ && queue_.try_dequeue(pending)) {
      CURL *easy = pending.easy;
      if (!easy) {
        Result cancelled{};
        auto it = std::find_if(active.begin(), active.end(),
                               [&](const auto &entry) { return entry.second->future.is(pending.cancelled_future); });

        if (pending.resume) {
          if (it != active.end()) {
            easy = it->first;
            CURLcode error = curl_easy_pause(easy, CURLPAUSE_CONT);

            if (error) {
              completed_batch.push_back(create_result(easy, error, std::move(it->second)));
              active.erase(it);
              curl_multi_remove_handle(multi_handle_, easy);
              release_handle(easy);
            }

            added_any = true;
          }
          // The future may own callbacks that retain the client.
          cancelled.cancelled_future = std::move(pending.cancelled_future);
          completed_batch.push_back(std::move(cancelled));
          continue;
        }

        if (it != active.end()) {
          easy = it->first;
          curl_multi_remove_handle(multi_handle_, easy);
          cancelled.request = std::move(it->second);
          active.erase(it);
          release_handle(easy);
        }
        // A callback can retain the client. Release these references on the
        // loop so its destructor cannot try to join its own worker thread.
        cancelled.cancelled_future = std::move(pending.cancelled_future);
        completed_batch.push_back(std::move(cancelled));
        continue;
      }

      const CURLMcode mcurl_code = curl_multi_add_handle(multi_handle_, easy);
      if (mcurl_code != CURLM_OK) {
        if (interpreter_is_finalizing()) {
          abandon(pending.request.get());
        } else {
          acq_gil gil;
          if (gil.is_valid()) {
            try {
              loop_call_soon_threadsafe_(nb::cpp_function([request = std::move(pending.request), mcurl_code]() {
                if (nb::cast<bool>(request->future.attr("done")())) {
                  return;
                }
                const char *err = curl_multi_strerror(mcurl_code);
                auto message = "CURLM " + std::to_string((int)mcurl_code) + ": " + (err ? err : "unknown error");
                py_object exc = nb::steal(PyObject_CallFunction(PyExc_RuntimeError, "s", message.c_str()));
                set_future_exception(*request, exc);
              }));
            } catch (...) {
            }
          } else {
            abandon(pending.request.get());
          }
        }

        release_handle(easy);
        continue;
      }

      active.emplace(easy, std::move(pending.request));
      added_any = true;
    }

    if (!running_) {
      break;
    }

    if (added_any) {
      curl_multi_perform(multi_handle_, &still_running_);
      // A transfer can complete inside this very call (file://, immediate
      // errors). Deliver it now instead of after the next poll.
      collect();
    }
    deliver();

    long timeout_ms = -1;
    curl_multi_timeout(multi_handle_, &timeout_ms);
    // curl_multi_poll() rejects negative timeouts (returns at once). When curl
    // has no timer: idle -> block until the next enqueue()/close() wakes us via
    // curl_multi_wakeup(); transfers in flight -> keep the 100ms safety net.
    if (timeout_ms < 0 || timeout_ms > MAX_POLL_MS) {
      timeout_ms = active.empty() ? MAX_POLL_MS : 100;
    }

    // Exchange on both sides so a producer either wakes this poll or publishes
    // its command before the queue check. Clear with an exchange too so that a
    // producer racing with the end of a poll also publishes to the next poll.
    polling_.exchange(true, std::memory_order_acq_rel);

    if (queue_.peek()) {
      polling_.exchange(false, std::memory_order_acq_rel);
      continue;
    }

    int numfds = 0;
    curl_multi_poll(multi_handle_, nullptr, 0, static_cast<int>(timeout_ms), &numfds);
    polling_.exchange(false, std::memory_order_acq_rel);

    if (!running_) {
      break;
    }

    curl_multi_perform(multi_handle_, &still_running_);
    if (collect()) {
      deliver();
    }
  }

  collect();
  deliver();

  auto shutdown = [&](bool python_available) {
    auto dispose_request = [&](Request *req) {
      if (!python_available) {
        abandon(req);
        return;
      }
      try {
        loop_call_soon_threadsafe_(nb::cpp_function([future = std::move(req->future)]() { future.attr("cancel")(); }));
      } catch (...) {
      }
    };

    for (auto &[easy, request] : active) {
      curl_multi_remove_handle(multi_handle_, easy);
      curl_easy_cleanup(easy);
      dispose_request(request.get());
    }
    active.clear();

    WorkerCommand pending;
    while (queue_.try_dequeue(pending)) {
      if (pending.easy) {
        curl_easy_cleanup(pending.easy);
        dispose_request(pending.request.get());
      } else if (!python_available) {
        (void)pending.cancelled_future.release();
      }
    }
  };

  // Requests own Python objects. Drain both attached and queued requests before freeing curl.
  if (interpreter_is_finalizing()) {
    shutdown(false);
  } else {
    acq_gil gil;
    shutdown(gil.is_valid());
  }
}

// Event loop thread: complete every finished transfer handed over by the
// worker.
void RedC::drain_completed() {
  auto alive = alive_;
  std::vector<Result> batch;
  while (result_queue_.try_dequeue(batch)) {
    for (auto &req : batch) {
      complete_request_future(req);
    }
    // Releasing a callback can drop the last reference to this client.
    batch.clear();
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
  }
}

void RedC::CHECK_RUNNING() {
  if (!running_) {
    throw std::runtime_error("RedC can't be used after being closed");
  }
}

// A Python exception raised inside a libcurl callback must never unwind through
// libcurl's C frames: that leaves the transfer hanging (asyncio backend) or
// aborts the process (worker thread). Save it and re-raise it to the caller.
static void record_python_error(Request *req, nb::python_error &e) {
  e.restore();
  PyObject *type, *value, *traceback;
  PyErr_Fetch(&type, &value, &traceback);
  PyErr_NormalizeException(&type, &value, &traceback);
  if (traceback && value) {
    PyException_SetTraceback(value, traceback);
  }
  Py_XDECREF(type);
  Py_XDECREF(traceback);
  if (value) {
    req->error_value = nb::steal<py_object>(value);
  } else {
    PyErr_Clear();
  }
}

size_t RedC::read_async_body(char *buffer, size_t size, size_t nitems, Request *request) {
  acq_gil gil;
  if (!gil.is_valid() || request->body_stream.is_none()) {
    return 0;  // end of input
  }

  try {
    auto memview = mv_from_buffer(buffer, size * nitems);
    auto result = request->body_stream_readinto(memview);
    return nb::cast<curl_off_t>(result);
  } catch (nb::python_error &e) {
    record_python_error(request, e);
    return CURL_READFUNC_ABORT;
  } catch (...) {
    return CURL_READFUNC_ABORT;
  }
}

static size_t read_owned_upload(char *buffer, size_t capacity, const py_object &readinto, Request *request) {
  acq_gil gil;
  if (!gil.is_valid()) {
    return CURL_READFUNC_ABORT;
  }

  try {
    auto storage = nb::steal<py_object>(PyByteArray_FromStringAndSize(nullptr, capacity));
    if (!storage.is_valid()) {
      nb::detail::raise_python_error();
    }

    char *staging = PyByteArray_AS_STRING(storage.ptr());
    // A custom reader can inspect the destination before filling it.
    std::memset(staging, 0, capacity);

    // Keep the bytearray pinned even if readinto releases the view it receives.
    auto owner = nb::steal<py_object>(PyMemoryView_FromObject(storage.ptr()));
    if (!owner.is_valid()) {
      nb::detail::raise_python_error();
    }

    auto destination = nb::steal<py_object>(PyMemoryView_FromObject(owner.ptr()));
    if (!destination.is_valid()) {
      nb::detail::raise_python_error();
    }

    const size_t written = nb::cast<size_t>(readinto(destination));
    if (written == CURL_READFUNC_ABORT || written == CURL_READFUNC_PAUSE) {
      return written;
    }
    if (written > capacity) {
      return CURL_READFUNC_ABORT;
    }

    std::memcpy(buffer, staging, written);
    return written;
  } catch (nb::python_error &e) {
    record_python_error(request, e);
    return CURL_READFUNC_ABORT;
  } catch (...) {
    return CURL_READFUNC_ABORT;
  }
}

size_t RedC::read_callback(char *buffer, size_t size, size_t nitems, Request *request) {
  return read_owned_upload(buffer, size * nitems, request->body_stream_readinto, request);
}

size_t RedC::mime_read_callback(char *buffer, size_t size, size_t nitems, void *arg) {
  auto *stream = static_cast<MimeStream *>(arg);
  return read_owned_upload(buffer, size * nitems, stream->readinto, stream->request);
}

// libcurl rewinds a body to send it again after a redirect or an auth challenge.
static int seek_upload(const py_object &stream, curl_off_t position, Request *request) {
  acq_gil gil;
  if (!gil.is_valid()) {
    return CURL_SEEKFUNC_FAIL;
  }

  try {
    stream.attr("seek")(position);
    return CURL_SEEKFUNC_OK;
  } catch (nb::python_error &e) {
    record_python_error(request, e);
    return CURL_SEEKFUNC_FAIL;
  } catch (...) {
    return CURL_SEEKFUNC_FAIL;
  }
}

int RedC::seek_callback(Request *request, curl_off_t offset, int) {
  return seek_upload(request->body_stream, request->body_stream_start + offset, request);
}

int RedC::mime_seek_callback(void *arg, curl_off_t offset, int) {
  auto *stream = static_cast<MimeStream *>(arg);
  return seek_upload(stream->stream, stream->start + offset, stream->request);
}

size_t RedC::header_callback(char *buffer, size_t size, size_t nitems, Request *clientp) {
  size_t total_size = size * nitems;
  const bool blank = (total_size == 2 && buffer[0] == '\r' && buffer[1] == '\n');

  if (clientp->saw_header_end) {
    // After the blank line that ends a response's headers, libcurl delivers
    // either the next response of the chain (redirect, 1xx: starts with
    // "HTTP/") or the trailers of the finished one. Keep trailers out of
    // `headers`.
    if (total_size >= 5 && memcmp(buffer, "HTTP/", 5) == 0) {
      clientp->saw_header_end = false;
    } else if (!blank) {
      clientp->trailers.insert(clientp->trailers.end(), buffer, buffer + total_size);
      return total_size;
    } else {
      return total_size;
    }
  }

  clientp->headers.insert(clientp->headers.end(), buffer, buffer + total_size);

  if (blank) {
    clientp->saw_header_end = true;
  }

  return total_size;
}

size_t RedC::progress_callback(Request *clientp, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal,
                               curl_off_t ulnow) {
  if (clientp->has_progress_callback) {
    try {
      acq_gil gil;
      if (!gil.is_valid()) {
        return 1;  // abort transfer
      }
      clientp->progress_callback(dltotal, dlnow, ultotal, ulnow);
    } catch (const std::exception &e) {
      std::cerr << "Error in progress_callback: " << e.what() << std::endl;
      return 1;  // abort transfer
    }
  }

  return 0;
}

int RedC::debug_callback(CURL *handle, curl_infotype type, char *data, size_t size, void *userp) {
  Request *req = static_cast<Request *>(userp);
  if (type == CURLINFO_TEXT) {
    req->verbose_output.insert(req->verbose_output.end(), data, data + size);
  }
  return 0;
}

size_t RedC::stream_header_callback(char *buffer, size_t size, size_t nitems, Request *request) {
  const bool previous_end = request->saw_header_end;
  const auto written = header_callback(buffer, size, nitems, request);

  if (previous_end || !request->saw_header_end) {
    return written;
  }

  long status = 0;
  curl_easy_getinfo(request->easy_handle, CURLINFO_RESPONSE_CODE, &status);

  if (status < 200) {
    return written;
  }

  acq_gil gil;

  if (!gil.is_valid()) {
    return 0;
  }

  try {
    char *url = nullptr;
    curl_easy_getinfo(request->easy_handle, CURLINFO_EFFECTIVE_URL, &url);
    request->stream_callback.attr("set_headers")(status, py_bytes(request->headers.data(), request->headers.size()),
                                                 url ? url : "");

    return written;
  } catch (nb::python_error &e) {
    record_python_error(request, e);

    return 0;
  }
}

size_t RedC::stream_write_callback(char *data, size_t size, size_t nmemb, Request *request) {
  acq_gil gil;

  if (!gil.is_valid()) {
    return 0;
  }

  const size_t length = size * nmemb;

  try {
    const bool accepted = nb::cast<bool>(request->stream_callback.attr("write")(py_bytes(data, length)));

    return accepted ? length : CURL_WRITEFUNC_PAUSE;
  } catch (nb::python_error &e) {
    record_python_error(request, e);

    return 0;
  }
}

size_t RedC::write_callback(char *data, size_t size, size_t nmemb, Request *clientp) {
  size_t total_size = size * nmemb;
  if (clientp->has_stream_callback) {
    try {
      acq_gil gil;
      if (!gil.is_valid()) {
        return 0;  // abort transfer
      }
      clientp->stream_callback(py_bytes(data, total_size), total_size);
    } catch (const std::exception &e) {
      std::cerr << "Error in stream_callback: " << e.what() << std::endl;
      return 0;  // abort transfer
    }
  } else {
    if (!clientp->content_length_reserved && clientp->easy_handle) {
      clientp->content_length_reserved = true;
      curl_off_t cl = -1;
      curl_easy_getinfo(clientp->easy_handle, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &cl);
      if (cl > 0 && static_cast<size_t>(cl) <= MAX_RESPONSE_SIZE) {
        clientp->reserve_body(static_cast<size_t>(cl), clientp->direct_ok || static_cast<size_t>(cl) >= DIRECT_BODY_MIN);
      } else if (cl <= 0) {
        // Unknown length (chunked): start with one block and grow
        // geometrically.
        clientp->reserve_body(UNKNOWN_BODY_INITIAL, clientp->direct_ok);
      }
    }

    if (!clientp->append_body(data, total_size)) {
      std::cerr << "Response exceeded maximum allowed size of " << MAX_RESPONSE_SIZE << " bytes. "
                << "Use a stream callback instead" << std::endl;
      return 0;  // abort transfer
    }
  }

  return total_size;
}

string RedC::redc_curl_version() {
  std::ostringstream version_str;
  version_str << curl_version() << "\n";

  curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);

#ifdef LIBCURL_TIMESTAMP
  version_str << "Release-Date: " << LIBCURL_TIMESTAMP << "\n";
#endif

  if (info->protocols && info->protocols[0]) {
    version_str << "Protocols:";
    for (const char *const *p = info->protocols; *p; ++p)
      version_str << " " << *p;
    version_str << "\n";
  }

  if (info->feature_names && info->feature_names[0]) {
    std::vector<std::string> feats;
    for (const char *const *f = info->feature_names; *f; ++f)
      feats.emplace_back(*f);

    std::sort(feats.begin(), feats.end(), [](const std::string &a, const std::string &b) { return a < b; });

    version_str << "Features:";
    for (auto &f : feats)
      version_str << " " << f;
    version_str << "\n";
  }

  return version_str.str();
}

static int visit_request(Request *req, visitproc visit, void *arg) {
  if (!req) {
    return 0;
  }

  Py_VISIT(req->future.ptr());
  Py_VISIT(req->future_set_result.ptr());
  Py_VISIT(req->future_set_exception.ptr());
  Py_VISIT(req->loop.ptr());
  Py_VISIT(req->stream_callback.ptr());
  Py_VISIT(req->progress_callback.ptr());
  Py_VISIT(req->body_stream.ptr());
  Py_VISIT(req->body_stream_readinto.ptr());
  Py_VISIT(req->raw_data.ptr());
  Py_VISIT(req->error_value.ptr());
  Py_VISIT(req->body_obj.ptr());
  for (auto &ms : req->mime_streams) {
    Py_VISIT(ms.stream.ptr());
    Py_VISIT(ms.readinto.ptr());
  }
  return 0;
}

int redc_tp_traverse(PyObject *self, visitproc visit, void *arg) {
  Py_VISIT(Py_TYPE(self));
  if (!nb::inst_ready(self))
    return 0;
  RedC *me = nb::inst_ptr<RedC>(self);
  Py_VISIT(me->asyncio_.ptr());
  Py_VISIT(me->loop_.ptr());
  Py_VISIT(me->loop_call_soon_threadsafe_.ptr());
  Py_VISIT(me->loop_call_soon_.ptr());
  Py_VISIT(me->loop_create_future_.ptr());
  Py_VISIT(me->socket_event_callback_.ptr());
  Py_VISIT(me->timer_event_callback_.ptr());
  Py_VISIT(me->tick_callback_.ptr());
  Py_VISIT(me->drain_callback_.ptr());
  Py_VISIT(me->timer_handle_.ptr());
  Py_VISIT(me->tick_handle_.ptr());
  Py_VISIT(me->loop_add_reader_.ptr());
  Py_VISIT(me->loop_remove_reader_.ptr());
  Py_VISIT(me->loop_add_writer_.ptr());
  Py_VISIT(me->loop_remove_writer_.ptr());
  Py_VISIT(me->loop_call_later_.ptr());
  Py_VISIT(me->headers_cls_.ptr());
  Py_VISIT(me->default_header_lines_.ptr());

  for (auto &entry : me->active_requests_) {
    int ret = visit_request(entry.second.get(), visit, arg);
    if (ret) {
      return ret;
    }
  }
  for (auto &result : me->completed_batch_) {
    int ret = visit_request(result.request.get(), visit, arg);
    if (ret) {
      return ret;
    }
  }

  return 0;
}

int redc_tp_clear(PyObject *self) {
  // Break the cycles RedC -> Future -> Task -> coroutine -> Client -> RedC.
  // Handles are replaced by None, never left null: ~RedC() -> close() runs
  // right after this and still needs the loop methods to unregister sockets and
  // timers.
  RedC *c = nb::inst_ptr<RedC>(self);
  std::vector<py_object> drop;

  auto release = [&](py_object &o) {
    if (o.is_valid()) {
      drop.push_back(std::move(o));
      o = nb::none();
    }
  };

  auto release_req = [&](Request *req) {
    if (!req) {
      return;
    }
    release(req->future);
    release(req->future_set_result);
    release(req->future_set_exception);
    release(req->loop);
    release(req->stream_callback);
    release(req->progress_callback);
    release(req->body_stream);
    release(req->body_stream_readinto);
    release(req->raw_data);
    release(req->error_value);
    for (auto &ms : req->mime_streams) {
      release(ms.stream);
      release(ms.readinto);
    }
  };

  for (auto &entry : c->active_requests_) {
    release_req(entry.second.get());
  }
  for (auto &result : c->completed_batch_) {
    release_req(result.request.get());
  }

  drop.push_back(std::move(c->default_header_lines_));

  (void)drop;
  return 0;
}

PyType_Slot slots[] = {{Py_tp_traverse, (void *)redc_tp_traverse}, {Py_tp_clear, (void *)redc_tp_clear}, {0, nullptr}};

void bind_websocket(nb::module_ &m);

// The input stays owned by Python throughout the scan; the result owns its bytes.
static py_object charset_fast(const nb::str &value) {
  if (!PyUnicode_IS_ASCII(value.ptr())) {
    return nb::borrow(Py_NotImplemented);
  }

  const auto *data = reinterpret_cast<const char *>(PyUnicode_1BYTE_DATA(value.ptr()));
  const auto length = static_cast<size_t>(PyUnicode_GET_LENGTH(value.ptr()));
  std::string_view charset;

  if (!redc_charset::parse(std::string_view(data, length), charset)) {
    return nb::borrow(Py_NotImplemented);
  }

  PyObject *result = PyUnicode_New(static_cast<Py_ssize_t>(charset.size()), 127);

  if (!result) {
    nb::detail::raise_python_error();
  }

  auto *output = PyUnicode_1BYTE_DATA(result);

  for (size_t i = 0; i < charset.size(); ++i) {
    const unsigned char c = charset[i];
    output[i] = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
  }

  return nb::steal<py_object>(result);
}

NB_MODULE(redc_ext, m) {
  m.attr("_READFUNC_PAUSE") = CURL_READFUNC_PAUSE;
  bind_websocket(m);
  m.def("_charset_fast", &charset_fast, arg("content_type"));

  nb::class_<TransferDetails>(m, "_TransferDetails").def("attributes", &TransferDetails::attributes);

  nb::class_<RedC>(m, "RedC", nb::type_slots(slots))
      .def(nb::init<const long &, const bool &, const long &, const long &, const long &, const long &, const long &,
                    const long &, const bool &, const py_object &>(),
           arg("read_buffer_size"), arg("persist_cookies"), arg("max_total_connections"), arg("max_host_connections"),
           arg("max_idle_connections"), arg("max_concurrent_streams"), arg("pool_min_size"), arg("pool_max_size"),
           arg("threaded"), arg("default_headers") = nb::none())
      .def("set_ca_bundle", &RedC::set_ca_bundle)

      .def("set_pinned_public_key", &RedC::set_pinned_public_key)

      .def("set_client_cert", &RedC::set_client_cert)

      .def("require_ocsp_staple", &RedC::require_ocsp_staple)

      .def("set_doh_url", &RedC::set_doh_url)

      .def("set_dns_servers", &RedC::set_dns_servers)

      .def("set_happy_eyeballs_delay", &RedC::set_happy_eyeballs_delay)

      .def("set_netrc", &RedC::set_netrc)

      .def("is_running", &RedC::is_running)
      .def("cancel", &RedC::cancel, arg("future"))
      .def("resume_stream", &RedC::resume_stream, arg("future"))
      .def("request", &RedC::request, arg("method"), arg("url"), arg("params") = nb::none(),
           arg("raw_data") = nb::none(), arg("data") = nb::none(), arg("files") = nb::none(),
           arg("headers") = nb::none(), arg("cookies") = nb::none(), arg("http_version") = "3",
           arg("tls_version") = "default", arg("tls_version_max") = "default", arg("timeout_ms") = 60 * 1000,
           arg("connect_timeout_ms") = 0, arg("allow_redirects") = true, arg("proxy_url") = "", arg("no_proxy") = "",
           arg("no_proxy_set") = false, arg("interface") = "", arg("unix_socket") = "", arg("ip_version") = "any",
           arg("auth") = nb::none(), arg("verify") = true, arg("cert") = "", arg("stream_callback") = nb::none(),
           arg("progress_callback") = nb::none(), arg("verbose") = false, arg("keep_alive") = true,
           arg("tls_groups") = "", arg("async_body") = false)
      .def("get_cookies", &RedC::get_cookies, arg("netscape") = false)
      .def("clear_cookies", &RedC::clear_cookies)
      .def("curl_version", &RedC::redc_curl_version, nb::call_guard<nb::gil_scoped_release>())
      .def("close", &RedC::close, nb::call_guard<nb::gil_scoped_release>());
}
