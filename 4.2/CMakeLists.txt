cmake_minimum_required(VERSION 3.15)

project(Lab4_PKI VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(PROJ_ROOT "${CMAKE_SOURCE_DIR}/..")

set(MY_OPENSSL_INCLUDE "${PROJ_ROOT}/include")

if(MSVC)
    message(STATUS ">> Detected Compiler: MSVC (Microsoft Visual C++)")
    
    set(MY_LIB_PATH "${PROJ_ROOT}/lib/msvc")

    set(OPENSSL_LIBS libcrypto libssl)
    
    set(SYS_LIBS ws2_32 crypt32 user32 advapi32)

elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(STATUS ">> Detected Compiler: Clang")
    
    set(MY_LIB_PATH "${PROJ_ROOT}/lib/clang")
    
    set(OPENSSL_LIBS crypto ssl)
    
    set(SYS_LIBS ws2_32 crypt32)

elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    message(STATUS ">> Detected Compiler: GCC")
    
    set(MY_LIB_PATH "${PROJ_ROOT}/lib/gcc")
    
    set(OPENSSL_LIBS crypto ssl)
    
    set(SYS_LIBS ws2_32 crypt32)

else()
    message(WARNING ">> Unknown Compiler: ${CMAKE_CXX_COMPILER_ID}. Defaulting to GCC path.")
    set(MY_LIB_PATH "${PROJ_ROOT}/lib/gcc")
    set(OPENSSL_LIBS crypto ssl)
    set(SYS_LIBS ws2_32 crypt32)
endif()

message(STATUS "   OpenSSL Include: ${MY_OPENSSL_INCLUDE}")
message(STATUS "   OpenSSL Lib Path: ${MY_LIB_PATH}")

file(GLOB SOURCES "src/*.cpp")

add_executable(cert_tool ${SOURCES})

target_include_directories(cert_tool PRIVATE ${MY_OPENSSL_INCLUDE})

target_link_directories(cert_tool PRIVATE ${MY_LIB_PATH})

target_link_libraries(cert_tool PRIVATE ${OPENSSL_LIBS} ${SYS_LIBS})
