cmake_minimum_required(VERSION 3.20)

project(MiniShield
    VERSION 0.3.1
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
option(MINISHIELD_ENABLE_TSAN "Build tests with ThreadSanitizer" OFF)

if(MINISHIELD_BUILD_TESTS)
    enable_testing()

    find_package(Threads REQUIRED)

    add_executable(minishield_tests tests/test_main.cpp)
    target_link_libraries(minishield_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_aip_tests tests/test_aip.cpp)
    target_link_libraries(minishield_aip_tests PRIVATE MiniShield Threads::Threads)

    add_executable(minishield_ui_tests tests/test_ui.cpp)
    target_link_libraries(minishield_ui_tests PRIVATE MiniShield Threads::Threads)

    if(MINISHIELD_ENABLE_TSAN)
        if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
            foreach(test_target IN ITEMS
                    minishield_tests
                    minishield_aip_tests
                    minishield_ui_tests)
                target_compile_options(${test_target} PRIVATE
                    -fsanitize=thread -fno-omit-frame-pointer -g
                )
                target_link_options(${test_target} PRIVATE -fsanitize=thread)
            endforeach()
        else()
            message(FATAL_ERROR "ThreadSanitizer requires GCC or Clang")
        endif()
    endif()

    add_test(NAME MiniShieldTests COMMAND minishield_tests)
    add_test(NAME MiniShieldAIPTests COMMAND minishield_aip_tests)
    add_test(NAME MiniShieldUITests COMMAND minishield_ui_tests)
endif()
