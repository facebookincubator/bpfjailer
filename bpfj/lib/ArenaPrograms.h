// Copyright (c) Meta Platforms, Inc. and affiliates.

#pragma once

#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <libarena/common.h>
#include "bpfj/err/StdExpected.h"

struct bpfj_runtime_info_args;

namespace bpfjailer::heap {

class BPFAllocProgram {
 public:
  BPFAllocProgram() noexcept = default;
  explicit BPFAllocProgram(struct bpf_program* program) noexcept
      : program_(program) {}
  explicit BPFAllocProgram(int fd) noexcept : ownedFd_(fd) {}
  ~BPFAllocProgram() {
    if (ownedFd_ >= 0) {
      ::close(ownedFd_);
    }
  }

  BPFAllocProgram(const BPFAllocProgram&) = delete;
  BPFAllocProgram& operator=(const BPFAllocProgram&) = delete;
  BPFAllocProgram(BPFAllocProgram&& other) noexcept
      : program_(std::exchange(other.program_, nullptr)),
        ownedFd_(std::exchange(other.ownedFd_, -1)) {}
  BPFAllocProgram& operator=(BPFAllocProgram&& other) noexcept {
    if (this != &other) {
      if (ownedFd_ >= 0) {
        ::close(ownedFd_);
      }
      program_ = std::exchange(other.program_, nullptr);
      ownedFd_ = std::exchange(other.ownedFd_, -1);
    }
    return *this;
  }

  int fd() const noexcept {
    return program_ ? bpf_program__fd(program_) : ownedFd_;
  }
  struct bpf_program* program() const noexcept {
    return program_;
  }

 private:
  struct bpf_program* program_ = nullptr;
  int ownedFd_ = -1;
};

class BPFAllocPrograms {
 public:
  enum class Op {
    RuntimeInit,
    RuntimeInfo,
    GetInfo,
    Reserve,
    Reset,
    Destroy,
    Malloc,
    MallocNoGrow,
    Calloc,
    CallocNoGrow,
    Free,
    Grow,
    MallocNoSleep,
    FreeNoSleep,
    Count,
  };

  static const char* name(Op op) noexcept {
    const auto index = static_cast<std::size_t>(op);
    return index < descriptors_.size() ? descriptors_[index].name : nullptr;
  }

  const BPFAllocProgram* entry(Op op) const noexcept {
    const auto index = static_cast<std::size_t>(op);
    if (index >= entries_.size()) {
      return nullptr;
    }
    const auto& program = entries_[index];
    return program.program() || program.fd() >= 0 ? &program : nullptr;
  }

  // The BPF object must outlive the borrowed bindings returned here.
  static err::Expected<BPFAllocPrograms> fromObject(struct bpf_object* object) {
    if (!object) {
      return err::Error(std::errc::invalid_argument, "Invalid BPF object");
    }
    BPFAllocPrograms allocPrograms;
    for (std::size_t i = 0; i < descriptors_.size(); ++i) {
      const auto* name = descriptors_[i].name;
      auto* program = bpf_object__find_program_by_name(object, name);
      if (!program && !descriptors_[i].required) {
        continue;
      }
      if (!program) {
        return err::Error(
            std::errc::no_such_file_or_directory,
            std::string("Missing arena program ") + name);
      }
      allocPrograms.entries_[i] = BPFAllocProgram(program);
    }
    return allocPrograms;
  }

  static err::Expected<BPFAllocPrograms> openPinned(
      const std::filesystem::path& directory,
      __u32 arenaMapId) {
    BPFAllocPrograms allocPrograms;
    for (std::size_t i = 0; i < descriptors_.size(); ++i) {
      const auto& descriptor = descriptors_[i];
      if (!descriptor.pinned) {
        continue;
      }
      const auto path = (directory / descriptor.name).string();
      const int fd = bpf_obj_get(path.c_str());
      if (fd < 0 && !descriptor.required && errno == ENOENT) {
        continue;
      }
      if (fd < 0) {
        return err::Error::fromErrno("Failed to open arena program " + path);
      }
      allocPrograms.entries_[i] = BPFAllocProgram(fd);
      if (auto result = validateArena(fd, arenaMapId); !result) {
        return result.error();
      }
    }
    return allocPrograms;
  }

  err::Expected<> pin(const std::filesystem::path& directory) const {
    struct Pin {
      const BPFAllocProgram& program;
      std::string path;
    };
    std::vector<Pin> pins;
    pins.reserve(descriptors_.size());
    for (std::size_t i = 0; i < descriptors_.size(); ++i) {
      const auto& descriptor = descriptors_[i];
      if (!descriptor.pinned) {
        continue;
      }
      const auto& entry = entries_[i];
      if (!descriptor.required && !entry.program() && entry.fd() < 0) {
        continue;
      }
      pins.push_back({entry, (directory / descriptor.name).string()});
    }

    for (std::size_t i = 0; i < pins.size(); ++i) {
      const auto& [entry, path] = pins[i];
      const int result = entry.program()
          ? bpf_program__pin(entry.program(), path.c_str())
          : bpf_obj_pin(entry.fd(), path.c_str());
      if (!result) {
        continue;
      }

      int rollbackError = 0;
      std::size_t rollbackIndex = 0;
      for (std::size_t j = 0; j < i; ++j) {
        if (::unlink(pins[j].path.c_str()) < 0 && errno != ENOENT &&
            !rollbackError) {
          rollbackError = errno;
          rollbackIndex = j;
        }
      }
      auto message = "Failed to pin arena program " + path;
      if (rollbackError) {
        message += ". Failed to unpin " + pins[rollbackIndex].path + " (" +
            std::make_error_code(std::errc(rollbackError)).message() + ")";
      }
      return err::Error(std::errc(-result), std::move(message));
    }
    return err::unit;
  }

  err::Expected<> setAutoload(bool enabled) const {
    for (std::size_t i = 0; i < entries_.size(); ++i) {
      const auto& entry = entries_[i];
      if (!descriptors_[i].required && !entry.program() && entry.fd() < 0) {
        continue;
      }
      if (!entry.program()) {
        return err::Error(
            std::errc::operation_not_supported,
            "Autoload requires programs from an open BPF object");
      }
      if (const int result =
              bpf_program__set_autoload(entry.program(), enabled)) {
        return err::Error(
            std::errc(-result), "Failed to set arena program autoload");
      }
    }
    return err::unit;
  }

  int getInfo(arena_get_info_args& args) const {
    return invoke(Op::GetInfo, args);
  }
  template <std::same_as<bpfj_runtime_info_args> Args>
  int runtimeInit(Args& args) const {
    return invoke(Op::RuntimeInit, args);
  }
  template <std::same_as<bpfj_runtime_info_args> Args>
  int runtimeInfo(Args& args) const {
    return invoke(Op::RuntimeInfo, args);
  }
  int reserve(arena_alloc_reserve_args& args) const {
    return invoke(Op::Reserve, args);
  }
  int malloc(uarena_malloc_args& args) const {
    return invoke(Op::Malloc, args);
  }
  int mallocNoGrow(uarena_malloc_args& args) const {
    return invoke(Op::MallocNoGrow, args);
  }
  int calloc(uarena_calloc_args& args) const {
    return invoke(Op::Calloc, args);
  }
  int callocNoGrow(uarena_calloc_args& args) const {
    return invoke(Op::CallocNoGrow, args);
  }
  int free(uarena_free_args& args) const {
    return invoke(Op::Free, args);
  }
  int grow(uarena_grow_args& args) const {
    return invoke(Op::Grow, args);
  }
  int mallocNoSleep(uarena_malloc_args& args) const {
    return invoke(Op::MallocNoSleep, args);
  }
  int freeNoSleep(uarena_free_args& args) const {
    return invoke(Op::FreeNoSleep, args);
  }
  int reset() const {
    return invoke(Op::Reset, nullptr, 0);
  }
  int destroy() const {
    return invoke(Op::Destroy, nullptr, 0);
  }

 private:
  struct Descriptor {
    const char* name;
    bool pinned;
    bool required;
  };
  static constexpr std::size_t kCount = static_cast<std::size_t>(Op::Count);
  inline static constexpr std::array<Descriptor, kCount> descriptors_ = {{
      {"bpfj_runtime_init", false, false},
      {"bpfj_runtime_info", true, false},
      {"arena_get_info", true, true},
      {"arena_alloc_reserve", false, true},
      {"arena_buddy_reset", false, true},
      {"arena_buddy_destroy", false, true},
      {"uarena_malloc", true, true},
      {"uarena_malloc_nogrow", true, true},
      {"uarena_calloc", false, true},
      {"uarena_calloc_nogrow", false, true},
      {"uarena_free", true, true},
      {"uarena_grow", true, true},
      {"uarena_malloc_nosleep", false, false},
      {"uarena_free_nosleep", false, false},
  }};
  std::array<BPFAllocProgram, kCount> entries_;

  static err::Expected<> validateArena(int fd, __u32 arenaMapId) {
    bpf_prog_info info{};
    __u32 length = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &length)) {
      return err::Error::fromErrno("Failed to inspect arena program");
    }
    const auto numMapIds = info.nr_map_ids;
    std::vector<__u32> maps(numMapIds);
    info = {};
    info.nr_map_ids = numMapIds;
    info.map_ids = reinterpret_cast<std::uintptr_t>(maps.data());
    length = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &length)) {
      return err::Error::fromErrno("Failed to read arena program maps");
    }
    if (std::find(maps.begin(), maps.end(), arenaMapId) == maps.end()) {
      return err::Error(
          std::errc::resource_unavailable_try_again,
          "Arena programs changed while opening the jail");
    }
    return err::unit;
  }

  int invoke(Op op, void* context, __u32 size) const {
    const auto* program = entry(op);
    if (!program || program->fd() < 0) {
      return -EBADF;
    }
    LIBBPF_OPTS(
        bpf_test_run_opts, options, .ctx_in = context, .ctx_size_in = size);
    const int result = bpf_prog_test_run_opts(program->fd(), &options);
    return result < 0 ? result : static_cast<std::int32_t>(options.retval);
  }

  template <typename Args>
  int invoke(Op op, Args& args) const {
    return invoke(op, &args, sizeof(args));
  }
};

} // namespace bpfjailer::heap
