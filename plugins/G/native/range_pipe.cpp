// Dedicated GF pipe binary; original disk-copy build keeps its exact checks.
#define CM_GF_PIPE_BUILD
#include "engine.cpp"
extern "C" __declspec(dllexport) unsigned cm_gf_pipe_abi() noexcept {return 1;}
