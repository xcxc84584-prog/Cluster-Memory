// Additive sparse-index ABI. Existing coordinate ABI and DLL stay unchanged.
#include "coordinate.cpp"
#include <algorithm>
#include <vector>
#include <memory>
#include <new>
#include <utility>
namespace {
constexpr U BYTE_STEP=65536, LINE_STEP=256, INDEX_CAP=32ULL*1024*1024;
struct Point { U p,l,w,flags; };
static_assert(sizeof(Point)==32);
struct Index {
 const std::uint8_t* source; U size; int enc;
 std::vector<Point> points;
 Index(const std::uint8_t* s,U n,int e):source(s),size(n),enc(e){}
};
struct Query { U a,b; };
struct Result { U a,b,scanned; int code; int reserved; };
static_assert(sizeof(Query)==16 && sizeof(Result)==32);
void advance(Point& st,U width,std::uint32_t cp) {
 if(cp==13){++st.l;st.w=1;st.flags=1;}
 else if(cp==10){if(!st.flags)++st.l;st.w=1;st.flags=0;}
 else {st.flags=0;++st.w;}
 st.p+=width;
}
Result lookup(const Index& ix,bool reverse,const Query& q) {
 Result res{0,0,0,0,0};
 if(!reverse&&q.a>=ix.size){res.code=ADDRESS_OUT_OF_RANGE;return res;}
 if(reverse&&(!q.a||!q.b)){res.code=COORDINATE_OUT_OF_RANGE;return res;}
 auto it=reverse?
   std::upper_bound(ix.points.begin(),ix.points.end(),std::pair<U,U>{q.a,q.b},
      [](const auto& v,const Point& p){return v<std::pair<U,U>{p.l,p.w};}):
   std::upper_bound(ix.points.begin(),ix.points.end(),q.a,
      [](U v,const Point& p){return v<p.p;});
 Point st=*(it-1); U start=st.p;
 while(st.p<ix.size) {
  if((!reverse&&st.p>q.a)||(reverse&&std::pair<U,U>{st.l,st.w}>std::pair<U,U>{q.a,q.b})) break;
  U width;std::uint32_t cp;
  if(!decode(ix.source,ix.size,st.p,ix.enc,width,cp)){res.code=DECODE_ERROR;return res;}
  res.scanned=st.p-start+width;
  if(cp!=13&&cp!=10&&((!reverse&&q.a==st.p)||(reverse&&q.a==st.l&&q.b==st.w))){
   res.a=reverse?st.p:st.l;res.b=reverse?0:st.w;return res;
  }
  advance(st,width,cp);
 }
 res.code=reverse?COORDINATE_OUT_OF_RANGE:ADDRESS_NOT_ALIGNED;
 return res;
}
}
F_API unsigned cm_f_index_abi(){return 1;}
F_API int cm_f_index_create(const std::uint8_t* s,U n,int enc,void** out,U* points,U* bytes){
 if(!out||!points||!bytes||(!s&&n)||enc<1||enc>3)return FUNCTION_INVALID;
 *out=nullptr;*points=0;*bytes=0;
 if(n>MAX_TEXT)return RESOURCE_LIMIT;
 try{
  auto ix=std::make_unique<Index>(s,n,enc);
  U reserve=n/LINE_STEP+n/BYTE_STEP+4;
  if(reserve>INDEX_CAP/sizeof(Point))return RESOURCE_LIMIT;
  ix->points.reserve(static_cast<std::size_t>(reserve));
  if(ix->points.capacity()>INDEX_CAP/sizeof(Point))return RESOURCE_LIMIT;
  Point st{0,1,1,0};ix->points.push_back(st);
  while(st.p<n){
   const auto& last=ix->points.back();
   if(st.p-last.p>=BYTE_STEP||st.l-last.l>=LINE_STEP){
    if(ix->points.size()==ix->points.capacity())return RESOURCE_LIMIT;
    ix->points.push_back(st);
   }
   U width;std::uint32_t cp;
   if(!decode(s,n,st.p,enc,width,cp))return DECODE_ERROR;
   advance(st,width,cp);
  }
  *points=ix->points.size();*bytes=ix->points.capacity()*sizeof(Point);
  *out=ix.release();return OK;
 }catch(const std::bad_alloc&){return RESOURCE_LIMIT;}catch(...){return FUNCTION_INVALID;}
}
F_API void cm_f_index_destroy(void* ptr){delete static_cast<Index*>(ptr);}
F_API int cm_f_index_batch(const void* ptr,int reverse,const Query* queries,U count,Result* results){
 if(!ptr||!queries||!results||(reverse!=0&&reverse!=1)||count>10000)return FUNCTION_INVALID;
 const auto& ix=*static_cast<const Index*>(ptr);
 for(U i=0;i<count;++i)results[i]=lookup(ix,reverse!=0,queries[i]);
 return OK;
}
