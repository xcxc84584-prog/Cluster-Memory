// G private C++20 native data engine. No path, credentials, or policy access.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <vector>
#include <chrono>
#include <algorithm>
#include <span>
#include <new>
#include <cstring>
static_assert(sizeof(void*)==8, "64-bit target required");
static_assert(__cplusplus>=202002L, "C++20 required");
using Check=int (*)(std::uint64_t,void*);
struct Hash {
    BCRYPT_ALG_HANDLE alg=nullptr;
    BCRYPT_HASH_HANDLE hash=nullptr;
    std::vector<unsigned char> obj;
    ~Hash(){if(hash) BCryptDestroyHash(hash); if(alg) BCryptCloseAlgorithmProvider(alg,0);}
    bool init(){
        if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0) return false;
        DWORD n=0,got=0;
        if(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&n),sizeof(n),&got,0)<0||got!=sizeof(n)||n==0||n>1048576) return false;
        obj.resize(n);
        return BCryptCreateHash(alg,&hash,obj.data(),n,nullptr,0,0)>=0;
    }
    bool add(std::span<unsigned char> data){return BCryptHashData(hash,data.data(),static_cast<ULONG>(data.size()),0)>=0;}
    bool finish(unsigned char* digest){return BCryptFinishHash(hash,digest,32,0)>=0;}
};
extern "C" __declspec(dllexport) std::uint32_t cm_native_abi() noexcept {return 1;}
// 0=success, 1=invalid argument, 2=source I/O, 3=dest I/O,
// 4=crypto, 5=authorization callback denied, 6=allocation/internal.
extern "C" __declspec(dllexport) int cm_copy_v1(
    std::uintptr_t source,std::uintptr_t dest,std::uint64_t offset,std::uint64_t length,
    std::uint32_t chunk,std::uint64_t checkpoint_bytes,std::uint32_t checkpoint_ms,
    Check check,void* ctx,std::uint64_t* transferred,unsigned char* digest,std::uint32_t* os_error) noexcept {
    if(!transferred||!digest||!os_error) return 1;
    *transferred=0; *os_error=0; std::memset(digest,0,32);
    if(!check||chunk==0||chunk>4u*1024*1024||checkpoint_bytes==0||checkpoint_ms==0||offset>INT64_MAX||length>std::uint64_t(INT64_MAX)-offset||source==dest) return 1;
    auto in=reinterpret_cast<HANDLE>(source), out=reinterpret_cast<HANDLE>(dest);
    if(GetFileType(in)!=FILE_TYPE_DISK||GetFileType(out)!=FILE_TYPE_DISK) return 1;
    BY_HANDLE_FILE_INFORMATION a{},b{};
    if(!GetFileInformationByHandle(in,&a)||!GetFileInformationByHandle(out,&b)){*os_error=GetLastError();return 1;}
    if(a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow) return 1;
    LARGE_INTEGER size{}, pos{}; pos.QuadPart=static_cast<LONGLONG>(offset);
    if(!GetFileSizeEx(in,&size)||size.QuadPart<0||offset+length>static_cast<std::uint64_t>(size.QuadPart)) return 1;
    if(!SetFilePointerEx(in,pos,nullptr,FILE_BEGIN)){*os_error=GetLastError();return 2;}
    try {
        Hash hash; if(!hash.init()) return 4;
        std::vector<unsigned char> buffer(chunk);
        using Clock=std::chrono::steady_clock;
        auto last=Clock::now(); std::uint64_t mark=0;
        while(*transferred<length){
            auto now=Clock::now();
            if(*transferred-mark>=checkpoint_bytes||now-last>=std::chrono::milliseconds(checkpoint_ms)){
                if(!check(*transferred,ctx)) return 5;
                mark=*transferred;last=Clock::now();
            }
            DWORD got=0, requested=static_cast<DWORD>(std::min<std::uint64_t>(chunk,length-*transferred));
            if(!ReadFile(in,buffer.data(),requested,&got,nullptr)||got==0){*os_error=GetLastError();return 2;}
            if(!hash.add(std::span(buffer.data(),got))) return 4;
            DWORD done=0;
            while(done<got){
                DWORD n=0;
                if(!WriteFile(out,buffer.data()+done,got-done,&n,nullptr)||n==0){*os_error=GetLastError();return 3;}
                done+=n; *transferred+=n;
            }
        }
        if(!check(*transferred,ctx)) return 5;
        if(!hash.finish(digest)) return 4;
        return 0;
    } catch(...) {return 6;}
}


// Bounded SPSC pipeline: producer reads and hashes in source order; caller writes
// in order and owns every authorization callback. No worker invokes Python.
#include <thread>
#include <mutex>
#include <condition_variable>
#include <stop_token>
#include <array>
namespace {
using Clock=std::chrono::steady_clock;
using Ns=std::chrono::nanoseconds;
std::uint64_t ns_since(Clock::time_point t){return static_cast<std::uint64_t>(std::chrono::duration_cast<Ns>(Clock::now()-t).count());}
struct Slot {std::vector<unsigned char> bytes; DWORD size=0;};
struct Ring {
    std::vector<Slot> slots;
    std::mutex mutex;
    std::condition_variable_any changed;
    std::size_t head=0,tail=0,ready=0;
    bool finished=false;
    int failure=0;
    DWORD error=0;
    std::array<unsigned char,32> digest{};
    std::uint64_t read_ns=0,hash_ns=0,producer_wait_ns=0;
    Ring(std::uint32_t n,std::uint32_t chunk):slots(n){for(auto& s:slots)s.bytes.resize(chunk);}
    void finish(int code,DWORD err=0){
        {std::lock_guard lock(mutex);failure=code;error=err;finished=true;}
        changed.notify_all();
    }
};
}
// metrics: read, hash, write, VU, producer wait, consumer wait (nanoseconds),
// callback count, allocated ring bytes. Stages overlap; times are not additive.
#ifdef CM_GF_PIPE_BUILD
#define CM_PIPELINE_EXPORT cm_gf_pipe_v1
#else
#define CM_PIPELINE_EXPORT cm_copy_pipeline_v1
#endif
extern "C" __declspec(dllexport) int CM_PIPELINE_EXPORT(
    std::uintptr_t source,std::uintptr_t dest,std::uint64_t offset,std::uint64_t length,
    std::uint32_t chunk,std::uint32_t buffers,std::uint64_t checkpoint_bytes,std::uint32_t checkpoint_ms,
    Check check,void* ctx,std::uint64_t* transferred,unsigned char* digest,std::uint32_t* os_error,
    std::uint64_t* metrics) noexcept {
    if(!transferred||!digest||!os_error||!metrics)return 1;
    *transferred=0;*os_error=0;std::memset(digest,0,32);std::fill_n(metrics,8,0);
    if(!check||chunk==0||chunk>4u*1024*1024||buffers<2||buffers>4||
       !checkpoint_bytes||!checkpoint_ms||offset>INT64_MAX||length>std::uint64_t(INT64_MAX)-offset||source==dest)return 1;
    auto in=reinterpret_cast<HANDLE>(source),out=reinterpret_cast<HANDLE>(dest);
#ifdef CM_GF_PIPE_BUILD
    // GF source remains a disk handle; output must be the inherited byte pipe.
    if(GetFileType(in)!=FILE_TYPE_DISK||GetFileType(out)!=FILE_TYPE_PIPE)return 1;
    if(length>(1ULL<<30)||offset>(1ULL<<40)||length>(1ULL<<40)-offset)return 1;
#else
    if(GetFileType(in)!=FILE_TYPE_DISK||GetFileType(out)!=FILE_TYPE_DISK)return 1;
    BY_HANDLE_FILE_INFORMATION a{},b{};
    if(!GetFileInformationByHandle(in,&a)||!GetFileInformationByHandle(out,&b)){*os_error=GetLastError();return 1;}
    if(a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow)return 1;
#endif
    LARGE_INTEGER size{},pos{};pos.QuadPart=static_cast<LONGLONG>(offset);
    if(!GetFileSizeEx(in,&size)||size.QuadPart<0||offset+length>static_cast<std::uint64_t>(size.QuadPart))return 1;
    if(!SetFilePointerEx(in,pos,nullptr,FILE_BEGIN)){*os_error=GetLastError();return 2;}
    try {
        Ring ring(buffers,chunk);
        metrics[7]=std::uint64_t(buffers)*chunk;
        std::jthread producer([&](std::stop_token stop){
            try {
                Hash hash;
                if(!hash.init()){ring.finish(4);return;}
                std::uint64_t read=0;
                while(read<length){
                    std::size_t index;
                    {
                        std::unique_lock lock(ring.mutex);
                        auto t=Clock::now();
                        bool ok=ring.changed.wait(lock,stop,[&]{return ring.ready<ring.slots.size();});
                        ring.producer_wait_ns+=ns_since(t);
                        if(!ok||stop.stop_requested())return;
                        index=ring.tail;
                    }
                    auto& s=ring.slots[index];
                    DWORD got=0,want=static_cast<DWORD>(std::min<std::uint64_t>(chunk,length-read));
                    auto t=Clock::now();
                    BOOL ok=ReadFile(in,s.bytes.data(),want,&got,nullptr);
                    DWORD err=ok?0:GetLastError();
                    ring.read_ns+=ns_since(t);
                    if(!ok||!got){ring.finish(2,err);return;}
                    if(stop.stop_requested())return;
                    t=Clock::now();
                    bool hashed=hash.add(std::span(s.bytes.data(),got));
                    ring.hash_ns+=ns_since(t);
                    if(!hashed){ring.finish(4);return;}
                    if(stop.stop_requested())return;
                    s.size=got;read+=got;
                    {std::lock_guard lock(ring.mutex);ring.tail=(ring.tail+1)%ring.slots.size();++ring.ready;}
                    ring.changed.notify_all();
                }
                auto t=Clock::now();
                bool ok=hash.finish(ring.digest.data());ring.hash_ns+=ns_since(t);
                ring.finish(ok?0:4);
            }catch(...){ring.finish(6);}
        });
        auto last=Clock::now();std::uint64_t mark=0;
        auto verify=[&]{
            auto t=Clock::now();int ok=check(*transferred,ctx);
            metrics[3]+=ns_since(t);++metrics[6];
            last=Clock::now();mark=*transferred;return ok!=0;
        };
        int rc=0;
        while(*transferred<length){
            if(*transferred-mark>=checkpoint_bytes||Clock::now()-last>=std::chrono::milliseconds(checkpoint_ms)){
                if(!verify()){rc=5;break;}
            }
            std::size_t index;
            {
                std::unique_lock lock(ring.mutex);
                auto t=Clock::now();
                bool ready=ring.changed.wait_for(lock,std::chrono::milliseconds(checkpoint_ms),[&]{return ring.ready||ring.finished;});
                metrics[5]+=ns_since(t);
                if(!ready)continue;
                if(ring.failure){rc=ring.failure;*os_error=ring.error;break;}
                if(!ring.ready){rc=2;break;}
                index=ring.head;
            }
            // Recheck after a blocking wait, before the next output write.
            if(Clock::now()-last>=std::chrono::milliseconds(checkpoint_ms)&&!verify()){rc=5;break;}
            auto& s=ring.slots[index];
            DWORD done=0;
            while(done<s.size){
                DWORD n=0;
                auto t=Clock::now();
                BOOL ok=WriteFile(out,s.bytes.data()+done,s.size-done,&n,nullptr);
                DWORD err=ok?0:GetLastError();
                metrics[2]+=ns_since(t);
                if(!ok||!n){*os_error=err;rc=3;break;}
                done+=n;*transferred+=n;
            }
            if(rc)break;
            {std::lock_guard lock(ring.mutex);ring.head=(ring.head+1)%ring.slots.size();--ring.ready;}
            ring.changed.notify_all();
        }
        if(rc)producer.request_stop();
        producer.join();
        metrics[0]=ring.read_ns;metrics[1]=ring.hash_ns;metrics[4]=ring.producer_wait_ns;
        if(rc)return rc;
        if(ring.failure){*os_error=ring.error;return ring.failure;}
        if(!ring.finished||*transferred!=length)return 6;
        if(!verify())return 5;
        std::memcpy(digest,ring.digest.data(),32);
        return 0;
    }catch(...){return 6;}
}
