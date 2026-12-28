cmake_minimum_required(VERSION 3.16)
project(KingLosslessAudio VERSION 0.2.0 LANGUAGES C)

option(KLA_BUILD_TESTS "Build KLA test and benchmark suite" ON)
option(KLA_BUILD_CLI   "Build KLA command-line tool" ON)

add_library(kla STATIC
    src/kla_hash.c
    src/kla_common.c
    src/kla_meta.c
    src/kla_enc.c
    src/kla_dec.c
)
target_include_directories(kla PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_include_directories(kla PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
set_target_properties(kla PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)
if (MSVC)
    target_compile_options(kla PRIVATE /W4 /WX /O2)
else()
    target_compile_options(kla PRIVATE -O3 -Wall -Wextra -Werror -Wpedantic)
endif()

if (KLA_BUILD_CLI)
    add_executable(kla_cli tools/kla_cli.c)
    target_link_libraries(kla_cli PRIVATE kla)
    set_target_properties(kla_cli PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    if (MSVC)
        target_compile_options(kla_cli PRIVATE /W4 /WX /O2)
    else()
        target_compile_options(kla_cli PRIVATE -O3 -Wall -Wextra -Werror -Wpedantic)
    endif()
endif()

if (KLA_BUILD_TESTS)
    enable_testing()
    add_executable(kla_test tests/kla_test.c)
    target_link_libraries(kla_test PRIVATE kla)
    if (NOT MSVC)
        target_link_libraries(kla_test PRIVATE m)
    endif()
    target_include_directories(kla_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    set_target_properties(kla_test PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    if (MSVC)
        target_compile_options(kla_test PRIVATE /W4 /WX /O2)
    else()
        target_compile_options(kla_test PRIVATE -O3 -Wall -Wextra -Werror -Wpedantic)
    endif()
    add_test(NAME kla_test COMMAND kla_test)
endif()
