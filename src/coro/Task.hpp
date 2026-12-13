#pragma once

#include <coro/SlabAllocator.hpp>
#include <coroutine>
#include <cstddef>
#include <exception>
#include <optional>
#include <utility>

namespace nxdrop {

template <typename T = void> class Task;

namespace detail {

struct FinalAwaiter {
  // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
  [[nodiscard]] bool await_ready() const noexcept { return false; }

  template <typename Promise>
  // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
  [[nodiscard]] std::coroutine_handle<> await_suspend(std::coroutine_handle<Promise> handle) const noexcept {
    if (handle.promise().continuation) {
      return handle.promise().continuation;
    }
    return std::noop_coroutine();
  }

  // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
  void await_resume() const noexcept {}
};

struct PromiseBase {
  std::coroutine_handle<> continuation;
  std::exception_ptr exception;

  static void *operator new(std::size_t size) { return SlabAllocator::current().allocate(size); }
  static void operator delete(void *ptr, std::size_t size) noexcept { SlabAllocator::current().deallocate(ptr, size); }

  // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
  [[nodiscard]] std::suspend_always initial_suspend() const noexcept { return {}; }
  // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
  [[nodiscard]] FinalAwaiter final_suspend() const noexcept { return {}; }

  void unhandled_exception() noexcept { exception = std::current_exception(); }
};

} // namespace detail

template <typename T> class [[nodiscard]] Task {
public:
  struct promise_type : detail::PromiseBase {
    std::optional<T> value;

    Task get_return_object() noexcept { return Task{std::coroutine_handle<promise_type>::from_promise(*this)}; }

    template <typename U = T> void return_value(U &&val) noexcept(std::is_nothrow_constructible_v<T, U &&>) {
      value.emplace(std::forward<U>(val));
    }

    T take_result() {
      if (exception) {
        std::rethrow_exception(exception);
      }
      if (!value.has_value()) {
        std::terminate();
      }
      return std::move(*value);
    }
  };

  using handle_type = std::coroutine_handle<promise_type>;

  Task() noexcept = default;
  explicit Task(handle_type handle) noexcept : handle_(handle) {}

  ~Task() {
    if (handle_) {
      handle_.destroy();
    }
  }

  Task(const Task &) = delete;
  Task &operator=(const Task &) = delete;

  Task(Task &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
  Task &operator=(Task &&other) noexcept {
    if (this != &other) {
      if (handle_) {
        handle_.destroy();
      }
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }

  struct Awaiter {
    handle_type handle;

    [[nodiscard]] bool await_ready() const noexcept { return !handle || handle.done(); }

    [[nodiscard]] std::coroutine_handle<> await_suspend(std::coroutine_handle<> continuation) const noexcept {
      handle.promise().continuation = continuation;
      return handle;
    }

    [[nodiscard]] T await_resume() const { return handle.promise().take_result(); }
  };

  Awaiter operator co_await() && noexcept { return Awaiter{handle_}; }

  T sync_wait() {
    handle_.resume();
    return handle_.promise().take_result();
  }

private:
  handle_type handle_{nullptr};
};

template <> class [[nodiscard]] Task<void> {
public:
  struct promise_type : detail::PromiseBase {
    Task get_return_object() noexcept { return Task{std::coroutine_handle<promise_type>::from_promise(*this)}; }

    // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
    void return_void() const noexcept {}

    void check_result() const {
      if (exception) {
        std::rethrow_exception(exception);
      }
    }
  };

  using handle_type = std::coroutine_handle<promise_type>;

  Task() noexcept = default;
  explicit Task(handle_type handle) noexcept : handle_(handle) {}

  ~Task() {
    if (handle_) {
      handle_.destroy();
    }
  }

  Task(const Task &) = delete;
  Task &operator=(const Task &) = delete;

  Task(Task &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
  Task &operator=(Task &&other) noexcept {
    if (this != &other) {
      if (handle_) {
        handle_.destroy();
      }
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }

  struct Awaiter {
    handle_type handle;

    [[nodiscard]] bool await_ready() const noexcept { return !handle || handle.done(); }

    [[nodiscard]] std::coroutine_handle<> await_suspend(std::coroutine_handle<> continuation) const noexcept {
      handle.promise().continuation = continuation;
      return handle;
    }

    void await_resume() const { handle.promise().check_result(); }
  };

  Awaiter operator co_await() && noexcept { return Awaiter{handle_}; }

  void sync_wait() {
    handle_.resume();
    handle_.promise().check_result();
  }

private:
  handle_type handle_{nullptr};
};

} // namespace nxdrop
