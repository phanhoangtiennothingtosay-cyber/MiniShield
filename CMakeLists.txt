cmake_minimum_required(VERSION 3.20)

project(MiniShield
    VERSION 0.2.0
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

if(MINISHIELD_BUILD_TESTS)
    enable_testing()

    find_package(Threads REQUIRED)

    add_executable(minishield_tests tests/test_main.cpp)
    target_link_libraries(minishield_tests
        PRIVATE MiniShield Threads::Threads
    )

    add_test(NAME MiniShieldTests COMMAND minishield_tests)
endif()
