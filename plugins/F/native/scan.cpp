// Incremental text indexing ABI v1. Caller owns all memory; no file I/O.
#include "coordinate.cpp"
#include <limits>
namespace {
constexpr U STEP=65536, CAP=(1ULL<<40), CHUNK=(4ULL<<20)+3;
struct State { U p,l,w,flags,last; };
struct Point { U p,l,w,flags; };
static_assert(sizeof(State)==40 && sizeof(Point)==32);
}
F_API unsigned cm_f_scan_abi(){return 1;}
F_API int cm_f_scan(const std::uint8_t* s,U n,int enc,int final,State* state,
                    Point* points,U capacity,U* count,U* used){
 if(!state||!points||!count||!used||(!s&&n)||n>CHUNK||enc<1||enc>3||
    (final!=0&&final!=1))return FUNCTION_INVALID;
 State st=*state; *count=0;*used=0;
 if(st.p>CAP||n>CAP-st.p||!st.l||!st.w||st.l>CAP+1||st.w>CAP+1||
    st.flags>1||(st.last!=std::numeric_limits<U>::max()&&st.last>st.p))return FUNCTION_INVALID;
 U i=0,k=0;
 while(i<n&&(final||n-i>=4)){
  U width; std::uint32_t cp;
  if(!decode(s,n,i,enc,width,cp))return DECODE_ERROR;
  if(st.last==std::numeric_limits<U>::max()||st.p-st.last>=STEP){
   if(k>=capacity)return RESOURCE_LIMIT;
   points[k++]={st.p,st.l,st.w,st.flags}; st.last=st.p;
  }
  if(cp==13){++st.l;st.w=1;st.flags=1;}
  else if(cp==10){if(!st.flags)++st.l;st.w=1;st.flags=0;}
  else {++st.w;st.flags=0;}
  st.p+=width;i+=width;
 }
 *state=st;*count=k;*used=i;return OK;
}

F_API int cm_f_scan_locate(const std::uint8_t* s,U n,int enc,const Point* point,
                          int reverse,U a,U b,U* out1,U* out2){
 if(!point||!out1||!out2||(!s&&n)||n>STEP+7||enc<1||enc>3||point->flags>1||
    point->p>CAP||n>CAP-point->p||!point->l||!point->w)return FUNCTION_INVALID;
 Point st=*point; U i=0;
 while(i<n){
  if((!reverse&&st.p>a)||(reverse&&(st.l>a||(st.l==a&&st.w>b))))break;
  U width;std::uint32_t cp;
  if(!decode(s,n,i,enc,width,cp))return DECODE_ERROR;
  if(cp!=13&&cp!=10&&((!reverse&&st.p==a)||(reverse&&st.l==a&&st.w==b))){
   *out1=reverse?st.p:st.l;*out2=reverse?0:st.w;return OK;
  }
  if(cp==13){++st.l;st.w=1;st.flags=1;}
  else if(cp==10){if(!st.flags)++st.l;st.w=1;st.flags=0;}
  else{++st.w;st.flags=0;}
  st.p+=width;i+=width;
 }
 return reverse?COORDINATE_OUT_OF_RANGE:ADDRESS_NOT_ALIGNED;
}
