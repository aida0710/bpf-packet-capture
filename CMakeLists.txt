cmake_minimum_required(VERSION 4.1)
project(bpf-packet-capture)

set(CMAKE_CXX_STANDARD 20)

add_executable(bpf-packet-capture main.cpp)
