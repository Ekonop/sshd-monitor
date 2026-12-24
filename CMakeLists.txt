cmake_minimum_required(VERSION 3.24)
project(sshd-monitor LANGUAGES CXX)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "$ENV{HOME}/.local" CACHE PATH "Default install prefix" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.8 REQUIRED COMPONENTS Gui Widgets DBus Qml)
qt_standard_project_setup(REQUIRES 6.8)

qt_add_executable(sshd-monitor
    src/main.cpp
    src/sshdwatcher.h
    src/sshdwatcher.cpp
)
target_include_directories(sshd-monitor PRIVATE src)
target_link_libraries(sshd-monitor PRIVATE Qt6::Gui Qt6::Widgets Qt6::DBus Qt6::Qml)

include(GNUInstallDirs)
install(TARGETS sshd-monitor)

configure_file(data/sshd-monitor.desktop.in sshd-monitor.desktop @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/sshd-monitor.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)

configure_file(data/sshd-monitor.service.in sshd-monitor.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/sshd-monitor.service
        DESTINATION ${CMAKE_INSTALL_DATADIR}/systemd/user)

enable_testing()
find_package(Qt6 REQUIRED COMPONENTS Test)
qt_add_executable(tst_sshdwatcher
    tests/tst_sshdwatcher.cpp
    src/sshdwatcher.h
    src/sshdwatcher.cpp
)
target_include_directories(tst_sshdwatcher PRIVATE src)
target_link_libraries(tst_sshdwatcher PRIVATE Qt6::Test Qt6::Gui Qt6::Widgets Qt6::DBus Qt6::Qml)
add_test(NAME cpp_sshdwatcher COMMAND tst_sshdwatcher)
set_tests_properties(cpp_sshdwatcher PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)
