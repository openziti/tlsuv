ENABLE_LANGUAGE(CXX)

find_package(Catch2 CONFIG REQUIRED)
message("catch2 is ${Catch2_CONFIG}")

find_package(parson CONFIG REQUIRED)

FILE(COPY ${CMAKE_CURRENT_SOURCE_DIR}/testdata DESTINATION ${CMAKE_CURRENT_BINARY_DIR}/ )
CONFIGURE_FILE(softhsm2.conf.in ${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf)

if (USE_OPENSSL)
    find_library(softhsm_lib softhsm2 PATH_SUFFIXES softhsm)
    if (softhsm_lib)
        set(PKCS11_OPTS -DHSM_LIB=${softhsm_lib} -DHSM_CONFIG=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf)
        message("PKCS11 key test is ON")
        message("hsm lib = ${softhsm_lib}")
    else ()
        message("PKCS11 key test is OFF")
    endif ()


    find_program(softhsm_tool softhsm2-util)
    find_program(pk11 pkcs11-tool)
    if (softhsm_lib AND softhsm_tool AND pk11)
        add_custom_target(generate-test-hsm-data
                COMMAND rm -r ${CMAKE_CURRENT_SOURCE_DIR}/testdata/softhsm/*
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${softhsm_tool} --init-token --slot 0 --label "test token" --so-pin 1111 --pin 2222
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${pk11} --module ${softhsm_lib} -I
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${pk11} --module ${softhsm_lib} --keypairgen --key-type rsa:2048 --id 1 --label test-rsa --pin 2222
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${pk11} --module ${softhsm_lib} --keypairgen --key-type EC:prime256v1 --id 2 --label test-ec --pin 2222
                COMMAND openssl req -new -x509 -subj '/CN=test-rsa/' -sha256 -engine pkcs11 -keyform engine -key 'pkcs11:id=%01;type=private;pin-value=2222'
                        -out ${CMAKE_CURRENT_BINARY_DIR}/test-rsa.der -config p11.conf -outform DER
                COMMAND openssl req -new -x509 -subj '/CN=test-ec/' -sha256 -engine pkcs11 -keyform engine -key 'pkcs11:id=%02;type=private;pin-value=2222'
                        -out ${CMAKE_CURRENT_BINARY_DIR}/test-ec.der -config p11.conf -outform DER
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${pk11} --module ${softhsm_lib} --write-object ${CMAKE_CURRENT_BINARY_DIR}/test-rsa.der --type cert --id 1
                COMMAND SOFTHSM2_CONF=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf ${pk11} --module ${softhsm_lib} --write-object ${CMAKE_CURRENT_BINARY_DIR}/test-ec.der --type cert --id 2
                )
    endif()
endif()

set(test_srcs
        engine_tests.cpp
        server_tests.cpp
        fips_tests.cpp
        stream_tests.cpp
        stream_server_tests.cpp
        key_tests.cpp
        mldsa_tests.cpp
        connector_tests.cpp
)

# win32crypto peer-chain verification proof: mints test certificates with OpenSSL
# (from OPENSSL_ROOT_DIR, e.g. the mingw64 toolchain) at test time. The backend
# under test is win32crypto; OpenSSL is only the certificate factory here.
if (TLSUV_TLSLIB STREQUAL "win32crypto")
    find_package(OpenSSL REQUIRED)
    list(APPEND test_srcs win32crypto_verify_tests.cpp)
endif ()

# the temporary file keychain of the applesec client identity (macOS only, empty elsewhere)
if (TLSUV_TLSLIB STREQUAL "applesec")
    list(APPEND test_srcs applesec_keychain_tests.cpp)
endif ()

# tlsuv__add_ca_dir() is internal to the BoringSSL backend
if (TLSUV_TLSLIB STREQUAL "boringssl")
    list(APPEND test_srcs boringssl_ca_dir_tests.cpp)
endif ()

if (TLSUV_HTTP)
    list(APPEND test_srcs
            http_tests.cpp
            src_tests.cpp
            ws_tests.cpp
            compression_tests.cpp
    )
endif()


add_executable(all_tests
        all_tests.cpp ${test_srcs})
set_property(TARGET all_tests PROPERTY CXX_STANDARD 20)
target_include_directories(all_tests PRIVATE ../src)
target_compile_options(all_tests PRIVATE ${PKCS11_OPTS})
target_compile_definitions(all_tests PRIVATE TEST_DATA_DIR=${CMAKE_CURRENT_BINARY_DIR}/testdata)

if (WIN32)
    # set NOMINMAX to avoid Catch2 compile errors
    target_compile_definitions(all_tests PRIVATE NOMINMAX)
endif ()

# where the tests look for the test certificates at run time; override when the
# tests run on another machine than the one building them (e.g. Android device)
set(TLSUV_TEST_CERTS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/certs CACHE PATH "directory of test certificates at run time")
target_compile_definitions(all_tests PRIVATE
        TEST_${TLSUV_TLSLIB}
        TEST_SERVER_CA=${TLSUV_TEST_CERTS_DIR}/ca.pem
        TEST_SERVER_CERT=${TLSUV_TEST_CERTS_DIR}/server.crt
        TEST_SERVER_KEY=${TLSUV_TEST_CERTS_DIR}/server.key
        TEST_OTHER_CA=${TLSUV_TEST_CERTS_DIR}/other-ca.pem
        TEST_OTHER_CERT=${TLSUV_TEST_CERTS_DIR}/other-client.crt
        TEST_OTHER_KEY=${TLSUV_TEST_CERTS_DIR}/other-client.key
        )
if (softhsm_lib)
    target_compile_definitions(all_tests PRIVATE
            HSM_LIB=${softhsm_lib}
            HSM_CONFIG=${CMAKE_CURRENT_BINARY_DIR}/softhsm2.conf
            )
endif (softhsm_lib)

target_link_libraries(all_tests
        tlsuv
        Catch2::Catch2
        parson::parson
        )

if (TLSUV_TLSLIB STREQUAL "win32crypto")
    target_link_libraries(all_tests OpenSSL::Crypto)
elseif (TLSUV_TLSLIB STREQUAL "boringssl" OR TLSUV_TLSLIB STREQUAL "openssl")
    # openssl_fixtures.h: inspect CSRs, mint client certs for keychain keys
    find_package(OpenSSL REQUIRED)
    target_link_libraries(all_tests OpenSSL::Crypto)
else ()
    # applesec, mbedtls: OpenSSL is only the in-process TLS peer of fips_tests.cpp
    find_package(OpenSSL QUIET)
endif ()

# fips_tests.cpp: a raw OpenSSL/BoringSSL server as the peer of the client under test
if (TARGET OpenSSL::SSL)
    target_link_libraries(all_tests OpenSSL::SSL)
    target_compile_definitions(all_tests PRIVATE TEST_OPENSSL_PEER)
elseif (TLSUV_TLSLIB STREQUAL "boringssl")
    # tlsuv already links BoringSSL's libssl
    target_compile_definitions(all_tests PRIVATE TEST_OPENSSL_PEER)
else ()
    message(WARNING "tests: no OpenSSL found, the raw-peer TLS tests (fips_tests.cpp) are disabled")
endif ()

target_include_directories(all_tests PRIVATE ../src)

if (CMAKE_SYSTEM_NAME STREQUAL "iOS")
    # keychain access (the applesec client identity) needs an access group. The
    # simulator refuses to spawn a binary whose signature carries entitlements, so
    # embed them in a section as Xcode does for simulator builds, and ad-hoc sign.
    target_link_options(all_tests PRIVATE
            "LINKER:-sectcreate,__TEXT,__entitlements,${CMAKE_CURRENT_SOURCE_DIR}/ios-entitlements.plist")
    add_custom_command(TARGET all_tests POST_BUILD
            COMMAND codesign -f -s - $<TARGET_BUNDLE_DIR:all_tests>)
endif ()

find_program(GO_EXECUTABLE go REQUIRED)
set(TEST_SERVER_DIR ${CMAKE_CURRENT_SOURCE_DIR}/test_server)
set(TEST_SERVER_BINARY ${CMAKE_CURRENT_BINARY_DIR}/test-server-bin${CMAKE_EXECUTABLE_SUFFIX})
set(TEST_SERVER_PID_FILE ${CMAKE_CURRENT_BINARY_DIR}/test-server.pid)
set(TEST_SERVER_LOG_FILE ${CMAKE_CURRENT_BINARY_DIR}/test-server.log)

add_custom_command(
        OUTPUT ${TEST_SERVER_BINARY}
        COMMAND ${CMAKE_COMMAND} -E env GOWORK=off ${GO_EXECUTABLE} build -o ${TEST_SERVER_BINARY} .
        WORKING_DIRECTORY ${TEST_SERVER_DIR}
        DEPENDS ${TEST_SERVER_DIR}/test-server.go ${TEST_SERVER_DIR}/go.mod ${TEST_SERVER_DIR}/go.sum
        COMMENT "Building the Go test server"
)
add_custom_target(test-server-build DEPENDS ${TEST_SERVER_BINARY})
add_dependencies(all_tests test-server-build)

# Keep the manual target for developers who prefer to run the server themselves.
add_custom_target(test-server
        COMMAND ${TEST_SERVER_BINARY} -ca ${CMAKE_CURRENT_SOURCE_DIR}/certs/ca.pem -ca-key ${CMAKE_CURRENT_SOURCE_DIR}/certs/ca.key
        DEPENDS ${TEST_SERVER_BINARY}
        USES_TERMINAL
)

add_custom_target(run-tests
        BYPRODUCTS ${PROJECT_BINARY_DIR}/Testing/results.xml
        DEPENDS all_tests
        COMMAND ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:all_tests> -r xml -o ${PROJECT_BINARY_DIR}/Testing/results.xml)

include(CTest)
# Emulated tests (iOS simulator) need the NAME/COMMAND form, the only one that
# applies CMAKE_CROSSCOMPILING_EMULATOR; with a multi-config generator it also
# needs `ctest -C <config>`, so other builds keep the plain form. The report path
# is absolute because an emulated test does not run in this directory.
#
# mk_test(tag [extra]): runs the tests tagged [tag], `extra` is appended to the Catch2
# tag expression, e.g. "~[internet]" to leave out tests that need the internet.
macro(mk_test tag)
    if (CMAKE_CROSSCOMPILING_EMULATOR)
        add_test(NAME ${tag}_tests COMMAND all_tests [${tag}]${ARGN}
                -r junit::out=${CMAKE_CURRENT_BINARY_DIR}/TEST-${tag}.xml -r console)
    else ()
        add_test(${tag}_tests all_tests [${tag}]${ARGN} -r junit::out=TEST-${tag}.xml -r console)
    endif ()
endmacro()

mk_test(key)
mk_test(engine)
mk_test(server)
mk_test(stream)
mk_test(listener)
# needs the test server and its proxy, not the internet
mk_test(connector "~[internet]")

if (TLSUV_TLSLIB STREQUAL "win32crypto")
    mk_test(verify)
endif ()

if (TLSUV_HTTP)
    mk_test(http)
    mk_test(websocket)
endif (TLSUV_HTTP)

# The original add_test() form keeps these host-side fixtures available when a
# multi-config CTest invocation does not select a configuration with -C.
add_test(test_server_start
        ${TEST_SERVER_BINARY}
        -background
        -pid-file ${TEST_SERVER_PID_FILE}
        -log-file ${TEST_SERVER_LOG_FILE}
        -ca ${CMAKE_CURRENT_SOURCE_DIR}/certs/ca.pem
        -ca-key ${CMAKE_CURRENT_SOURCE_DIR}/certs/ca.key
)
set_tests_properties(test_server_start PROPERTIES
        FIXTURES_SETUP local_test_server
        TIMEOUT 30
)
add_test(test_server_stop
        ${TEST_SERVER_BINARY} -stop -pid-file ${TEST_SERVER_PID_FILE}
)
set_tests_properties(test_server_stop PROPERTIES
        FIXTURES_CLEANUP local_test_server
        TIMEOUT 15
)
set(server_dependent_tests connector_tests stream_tests)
if (TLSUV_HTTP)
    list(APPEND server_dependent_tests http_tests websocket_tests)
endif ()
set_tests_properties(${server_dependent_tests} PROPERTIES FIXTURES_REQUIRED local_test_server)

