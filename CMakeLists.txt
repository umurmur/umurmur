cmake_minimum_required(VERSION 3.16)

project(umurmurd VERSION 0.5.3 LANGUAGES C) # x-release-please-version

# Custom CMake modules
set(CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake/Modules")

# Versions

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

set(UMURMUR_VERSION ${PROJECT_VERSION})

find_package(Git)
if(NOT (CMAKE_BUILD_TYPE STREQUAL "Release") AND Git_FOUND AND EXISTS "${PROJECT_SOURCE_DIR}/.git")
  execute_process(COMMAND ${GIT_EXECUTABLE} rev-parse --short HEAD
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    RESULT_VARIABLE RETVAL
    OUTPUT_VARIABLE GIT_SHORT_SHA
    OUTPUT_STRIP_TRAILING_WHITESPACE)
  set(UMURMUR_VERSION "${PROJECT_VERSION}+git${GIT_SHORT_SHA}")
endif()

find_package(Libconfig REQUIRED)
find_package(ProtobufC REQUIRED)

include(SelectRTBackend)
SelectRTBackend()

include(SelectTLSBackend)
SelectTLSBackend("${SSL}")

include(Options)
include(Tools)
include(GNUInstallDirs)

include(CheckFunctionExists)
check_function_exists(strlcpy HAVE_STRLCPY)

# Look for Realtime scheduling capability using _GNU_SOURCE
include(CheckCSourceCompiles)
include(CMakePushCheckState)
cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
check_c_source_compiles("
#include <unistd.h>
#if !defined(_POSIX_PRIORITY_SCHEDULING) || (_POSIX_PRIORITY_SCHEDULING <= 0)
#error POSIX priority scheduling not available
#endif
#include <sched.h>
int main(void) { return sched_get_priority_min(SCHED_RR); }
" POSIX_PRIORITY_SCHEDULING)
cmake_pop_check_state()

if(POSIX_PRIORITY_SCHEDULING)
  set(UMURMURD_MAN_RT_OPT_CHAR "r")
  set(UMURMURD_MAN_RT_ENTRY ".It Fl r\nRun with realtime priority.")
else()
  set(UMURMURD_MAN_RT_OPT_CHAR "")
  set(UMURMURD_MAN_RT_ENTRY ".")
endif()

add_subdirectory(src)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/man")
  add_subdirectory(man)
endif()

enable_testing()
add_test(NAME umurmurd-help COMMAND $<TARGET_FILE:umurmurd> -h)
set_tests_properties(umurmurd-help PROPERTIES
  PASS_REGULAR_EXPRESSION "Usage: umurmurd"
)

install(
  FILES "umurmur.conf.example"
  DESTINATION "${CMAKE_INSTALL_FULL_SYSCONFDIR}/umurmur"
  PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ
  RENAME "umurmur.conf"
)

message(STATUS "Version: ${UMURMUR_VERSION}")
