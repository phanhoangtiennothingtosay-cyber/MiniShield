cmake_minimum_required(VERSION 3.20)

project(MiniShield
    VERSION 0.4.0
    DESCRIPTION "A minimal, zero-dependency C++20 request protection library"
    LANGUAGES CXX
)

add_library(MiniShield INTERFACE)
add_library(MiniShield::MiniShield ALIAS MiniShield)

target_include_directories(MiniShield
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_compile_features(MiniShield INTERFACE cxx_std_20)

option(MINISHIELD_BUILD_TESTS "Build MiniShield tests" ON)
option(MINISHIELD_ENABLE_ASAN "Build tests with AddressSanitizer" OFF)
option(MINISHIELD_ENABLE_UBSAN "Build tests with UndefinedBehaviorSanitizer" OFF)
option(MINISHIELD_ENABLE_TSAN "Build tests with ThreadSanitizer" OFF)

if(MINISHIELD_ENABLE_TSAN AND
   (MINISHIELD_ENABLE_ASAN OR MINISHIELD_ENABLE_UBSAN))
    message(FATAL_ERROR
        "TSan cannot be combined with ASan or UBSan in this configuration."
    )
endif()

if(MINISHIELD_BUILD_TESTS)
    enable_testing()

    find_package(Threads REQUIRED)

    add_executable(minishield_tests tests/test_main.cpp)
    target_link_libraries(minishield_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_aip_tests tests/test_aip.cpp)
    target_link_libraries(minishield_aip_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_ui_tests tests/test_ui.cpp)
    target_link_libraries(minishield_ui_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_waf_tests tests/test_waf.cpp)
    target_link_libraries(minishield_waf_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_proxy_tests tests/test_proxy.cpp)
    target_link_libraries(minishield_proxy_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_load_10k_tests tests/test_load_10k.cpp)
    target_link_libraries(minishield_load_10k_tests PRIVATE MiniShield Threads::Threads)

    if(UNIX)
        add_executable(minishield_localhost_load_1m_tests
            tests/test_load_localhost_1m.cpp
        )
        target_link_libraries(minishield_localhost_load_1m_tests
            PRIVATE MiniShield Threads::Threads
        )
    endif()

    # Keep sanitizer coverage aligned with the existing TSan core suite.
    # Synthetic load/throughput executables remain outside sanitizer instrumentation.
    set(MINISHIELD_SANITIZER_TARGETS
        minishield_tests
        minishield_aip_tests
        minishield_ui_tests
        minishield_waf_tests
        minishield_proxy_tests
    )

    if(MINISHIELD_ENABLE_ASAN OR MINISHIELD_ENABLE_UBSAN)
        if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
            message(FATAL_ERROR "ASan/UBSan requires GCC or Clang.")
        endif()

        set(_MINISHIELD_SANITIZER_FLAGS)

        if(MINISHIELD_ENABLE_ASAN)
            list(APPEND _MINISHIELD_SANITIZER_FLAGS -fsanitize=address)
        endif()

        if(MINISHIELD_ENABLE_UBSAN)
            list(APPEND _MINISHIELD_SANITIZER_FLAGS -fsanitize=undefined)
        endif()

        foreach(test_target IN LISTS MINISHIELD_SANITIZER_TARGETS)
            target_compile_options(${test_target} PRIVATE
                ${_MINISHIELD_SANITIZER_FLAGS}
                -fno-omit-frame-pointer
                -g
            )
            target_link_options(${test_target} PRIVATE
                ${_MINISHIELD_SANITIZER_FLAGS}
            )
        endforeach()

        message(STATUS "MiniShield ASan/UBSan instrumentation enabled")
    endif()

    if(MINISHIELD_ENABLE_TSAN)
        if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
            # A successful link does not guarantee that the host's TSan runtime
            # can actually start and track threads. Probe that before instrumenting
            # the project's test binaries (notably useful on Android/Termux toolchains).
            include(CheckCXXSourceRuns)

            set(_MINISHIELD_SAVED_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS}")
            set(_MINISHIELD_SAVED_REQUIRED_LINK_OPTIONS "${CMAKE_REQUIRED_LINK_OPTIONS}")
            set(_MINISHIELD_SAVED_REQUIRED_LIBRARIES "${CMAKE_REQUIRED_LIBRARIES}")

            string(APPEND CMAKE_REQUIRED_FLAGS
                " -fsanitize=thread -fno-omit-frame-pointer -g")
            list(APPEND CMAKE_REQUIRED_LINK_OPTIONS "-fsanitize=thread")
            set(CMAKE_REQUIRED_LIBRARIES Threads::Threads)

            check_cxx_source_runs([=[
                #include <atomic>
                #include <thread>
                #include <vector>

                int main() {
                    std::atomic<int> completed{0};
                    std::vector<std::thread> workers;
                    for (int i = 0; i < 4; ++i) {
                        workers.emplace_back([&completed] {
                            for (int n = 0; n < 100; ++n) {
                                completed.fetch_add(1, std::memory_order_relaxed);
                            }
                        });
                    }
                    for (auto& worker : workers) worker.join();
                    return completed.load(std::memory_order_relaxed) == 400 ? 0 : 1;
                }
            ]=] MINISHIELD_TSAN_RUNTIME_WORKS)

            set(CMAKE_REQUIRED_FLAGS "${_MINISHIELD_SAVED_REQUIRED_FLAGS}")
            set(CMAKE_REQUIRED_LINK_OPTIONS "${_MINISHIELD_SAVED_REQUIRED_LINK_OPTIONS}")
            set(CMAKE_REQUIRED_LIBRARIES "${_MINISHIELD_SAVED_REQUIRED_LIBRARIES}")

            if(MINISHIELD_TSAN_RUNTIME_WORKS)
                message(STATUS "ThreadSanitizer runtime probe passed; enabling TSan instrumentation")
                foreach(test_target IN LISTS MINISHIELD_SANITIZER_TARGETS)
                    target_compile_options(${test_target} PRIVATE
                        -fsanitize=thread -fno-omit-frame-pointer -g
                    )
                    target_link_options(${test_target} PRIVATE -fsanitize=thread)
                endforeach()
            else()
                message(WARNING
                    "ThreadSanitizer was requested, but its runtime smoke test could not "
                    "execute successfully on this host. Building and running the test "
                    "suite WITHOUT TSan instrumentation. This validates normal behavior, "
                    "not data-race freedom. Use the project's Linux CI for TSan validation. "
                    "To retry the probe, clear MINISHIELD_TSAN_RUNTIME_WORKS from the CMake cache."
                )
            endif()
        else()
            message(FATAL_ERROR "ThreadSanitizer requires GCC or Clang")
        endif()
    endif()

    add_test(NAME MiniShieldTests COMMAND minishield_tests)
    add_test(NAME MiniShieldAIPTests COMMAND minishield_aip_tests)
    add_test(NAME MiniShieldUITests COMMAND minishield_ui_tests)
    add_test(NAME MiniShieldWAFTests COMMAND minishield_waf_tests)
    add_test(NAME MiniShieldProxyTests COMMAND minishield_proxy_tests)
    add_test(NAME MiniShieldLoad10kTests COMMAND minishield_load_10k_tests)

    if(UNIX)
        add_test(
            NAME MiniShieldLocalhostLoad1MTests
            COMMAND minishield_localhost_load_1m_tests
        )
        set_tests_properties(MiniShieldLocalhostLoad1MTests
            PROPERTIES LABELS "load;localhost"
        )
    endif()
endif()
