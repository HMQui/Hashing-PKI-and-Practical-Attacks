# GCC
cmake .. -G "MinGW Makefiles"
cmake --build .

# Clang
cmake .. -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=clang++
cmake --build .

# MSVC
cmake -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release ..
nmake