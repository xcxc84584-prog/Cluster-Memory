// F stage7: independent scalar-aligned parts + ordered prefix reduction.
// Additive ABI: legacy scan.cpp and cm_f_scan.dll stay unchanged.
#include "scan.cpp"
#include <array>
#include <thread>
#include <algorithm>
#include <mutex>
#include <condition_variable>
#include <vector>
#include <new>
namespace {
constexpr unsigned MAX_WORKERS=8;
constexpr U MIN_PART=256ULL*1024;
struct Part {
 State st{};
 std::array<Point,68> points{};
 U count=0,used=0;
 int code=OK;
 bool leading_lf=false;
};
U aligned_cut(const std::uint8_t* s,U n,U i,int enc) {
 if(enc==1) {
  for(unsigned k=0;k<3&&i<n&&(s[i]&0xc0)==0x80;++k)++i;
 } else if(i+1<n) {
  unsigned u=enc==2?unsigned(s[i])|(unsigned(s[i+1])<<8):
                    (unsigned(s[i])<<8)|s[i+1];
  if(u>=0xdc00&&u<=0xdfff)i+=2;
 }
 return i;
}
void scan_part(const std::uint8_t* s,U n,int enc,bool final,Part& part) noexcept {
 auto st=part.st; U i=0,k=0;
 while(i<n&&(final||n-i>=4)) {
  U width;std::uint32_t cp;
  if(!decode(s,n,i,enc,width,cp)){part.code=DECODE_ERROR;return;}
  if(!i)part.leading_lf=cp==10;
  if(st.last==std::numeric_limits<U>::max()||st.p/STEP>st.last/STEP){
   if(k>=part.points.size()){part.code=RESOURCE_LIMIT;return;}
   part.points[k++]={st.p,st.l,st.w,st.flags};st.last=st.p;
  }
  if(cp==13){++st.l;st.w=1;st.flags=1;}
  else if(cp==10){if(!st.flags)++st.l;st.w=1;st.flags=0;}
  else {++st.w;st.flags=0;}
  st.p+=width;i+=width;
 }
 part.st=st;part.count=k;part.used=i;
}
Point translate(Point x,const State& prefix,U begin,bool leading_lf) {
 if(x.p==begin)return {x.p,prefix.l,prefix.w,prefix.flags};
 const U correction=leading_lf&&prefix.flags?1:0;
 return {x.p,prefix.l+x.l-1-correction,
         x.l==1?prefix.w+x.w-1:x.w,x.flags};
}

// Explicit per-scanner pool. No Python callbacks and no work past synchronous return.
class Pool {
 using Fn=void(*)(void*,unsigned) noexcept;
 std::mutex mu, admission;
 std::condition_variable work,done;
 std::vector<std::thread> threads;
 bool closing=false;
 U generation=0;
 unsigned active=0,completed=0;
 Fn fn=nullptr; void* ctx=nullptr;
 void worker(unsigned id) noexcept {
  U seen=0;
  std::unique_lock lock(mu);
  for(;;){
   work.wait(lock,[&]{return closing||generation!=seen;});
   if(closing)return;
   seen=generation;
   if(id>=active)continue;
   auto f=fn;auto p=ctx;
   lock.unlock();f(p,id);lock.lock();
   if(++completed==active-1)done.notify_one();
  }
 }
 void shutdown() noexcept {
  {std::lock_guard lock(mu);closing=true;}work.notify_all();
  for(auto& t:threads)if(t.joinable())t.join();
 }
public:
 const unsigned size;
 explicit Pool(unsigned n):size(n){
  try{threads.reserve(n-1);for(unsigned i=1;i<n;++i)threads.emplace_back([this,i]{worker(i);});}
  catch(...){shutdown();throw;}
 }
 ~Pool(){shutdown();}
 bool run(unsigned m,Fn f,void* p){
  std::unique_lock gate(admission,std::try_to_lock);
  if(!gate||m<1||m>size)return false;
  if(m==1){f(p,0);return true;}
  {std::lock_guard lock(mu);active=m;completed=0;fn=f;ctx=p;++generation;}
  work.notify_all();f(p,0);
  std::unique_lock lock(mu);
  done.wait(lock,[&]{return completed==m-1;});
  fn=nullptr;ctx=nullptr;return true;
 }
};
struct Work {const std::uint8_t* s;const U* cuts;Part* parts;unsigned m;int enc,final;};
void run_part(void* arg,unsigned k) noexcept{
 auto& w=*static_cast<Work*>(arg);
 scan_part(w.s+w.cuts[k],w.cuts[k+1]-w.cuts[k],w.enc,k+1<w.m||w.final,w.parts[k]);
}
}
F_API unsigned cm_f_parallel_abi(){return 1;}
static int scan_impl(const std::uint8_t* s,U n,int enc,int final,
       State* state,Point* points,U capacity,U* count,U* used,unsigned workers,
       unsigned* actual,Pool* pool){
 if(!state||!points||!count||!used||!actual||(!s&&n)||n>CHUNK||enc<1||enc>3||
    (final!=0&&final!=1)||workers<1||workers>MAX_WORKERS)return FUNCTION_INVALID;
 State initial=*state;
 *count=0;*used=0;*actual=0;
 if(initial.p>CAP||n>CAP-initial.p||!initial.l||!initial.w||
    initial.l>initial.p+1||initial.w>initial.p+1||initial.flags>1||
    (enc!=1&&initial.p%2)||
    (initial.last!=std::numeric_limits<U>::max()&&initial.last>=initial.p)||
    (initial.last==std::numeric_limits<U>::max()&&initial.p!=0))return FUNCTION_INVALID;
 if(!n){*actual=1;return OK;}
 std::array<U,MAX_WORKERS+1> cuts{};
 std::array<Part,MAX_WORKERS> parts{};
 unsigned want=std::min(workers,static_cast<unsigned>(std::max<U>(1,n/MIN_PART)));
 unsigned m=1;
 for(unsigned k=1;k<want;++k){
  U boundary=((initial.p+n*k/want)/STEP)*STEP;
  if(boundary<=initial.p)continue;
  U i=aligned_cut(s,n,boundary-initial.p,enc);
  if(i>cuts[m-1]&&i<n&&n-i>=4)cuts[m++]=i;
 }
 cuts[m]=n;
 for(unsigned k=0;k<m;++k){
  U p=initial.p+cuts[k];
  // Internal cuts are the first scalar in a new absolute checkpoint bucket.
  parts[k].st={p,1,1,0,k?((p/STEP)*STEP-1):initial.last};
 }
 try{
  Work job{s,cuts.data(),parts.data(),m,enc,final};
  if(pool){if(!pool->run(m,run_part,&job))return RESOURCE_LIMIT;}
  else{
   std::array<std::jthread,MAX_WORKERS-1> threads{};
   for(unsigned k=1;k<m;++k)threads[k-1]=std::jthread([&,k]{run_part(&job,k);});
   run_part(&job,0);
   for(unsigned k=1;k<m;++k)threads[k-1].join();
  }
 }catch(...){return RESOURCE_LIMIT;}
 State prefix=initial; U total=0,bytes=0;
 for(unsigned k=0;k<m;++k){
  const auto& p=parts[k];
  if(p.code)return p.code;
  if(total+p.count>capacity)return RESOURCE_LIMIT;
  if(k+1<m&&p.used!=cuts[k+1]-cuts[k])return DECODE_ERROR;
  for(U j=0;j<p.count;++j)points[total++]=translate(p.points[j],prefix,initial.p+cuts[k],p.leading_lf);
  if(p.used){
   Point end=translate({p.st.p,p.st.l,p.st.w,p.st.flags},prefix,initial.p+cuts[k],p.leading_lf);
   prefix.p=end.p;prefix.l=end.l;prefix.w=end.w;prefix.flags=end.flags;
   if(p.count)prefix.last=p.st.last;
  }
  bytes+=p.used;
 }
 *state=prefix;*count=total;*used=bytes;*actual=m;return OK;
}

F_API int cm_f_scan_parallel(const std::uint8_t* s,U n,int enc,int final,
 State* state,Point* points,U capacity,U* count,U* used,unsigned workers,unsigned* actual){
 return scan_impl(s,n,enc,final,state,points,capacity,count,used,workers,actual,nullptr);
}
F_API unsigned cm_f_pool_abi(){return 1;}
F_API int cm_f_pool_create(unsigned workers,void** out){
 if(!out||workers<1||workers>MAX_WORKERS)return FUNCTION_INVALID;
 *out=nullptr;try{*out=new Pool(workers);return OK;}catch(...){return RESOURCE_LIMIT;}
}
F_API void cm_f_pool_destroy(void* handle){delete static_cast<Pool*>(handle);}
F_API int cm_f_pool_scan(void* handle,const std::uint8_t* s,U n,int enc,int final,
 State* state,Point* points,U capacity,U* count,U* used,unsigned* actual){
 if(!handle)return FUNCTION_INVALID;
 auto* pool=static_cast<Pool*>(handle);
 return scan_impl(s,n,enc,final,state,points,capacity,count,used,pool->size,actual,pool);
}
