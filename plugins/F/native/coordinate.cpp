// F native ABI v1: no I/O, no source mutation, no untrusted code execution.
#include <cstdint>
#include <cstddef>
#include <limits>
#ifdef _WIN32
#define F_API extern "C" __declspec(dllexport)
#else
#define F_API extern "C" __attribute__((visibility("default")))
#endif
using U = std::uint64_t;
enum Error { OK=0, ADDRESS_OUT_OF_RANGE=1, ADDRESS_NOT_ALIGNED=2,
 COORDINATE_OUT_OF_RANGE=3, DECODE_ERROR=4, FUNCTION_INVALID=5, RESOURCE_LIMIT=6 };
constexpr U MAX_TEXT = 32ULL*1024*1024;
F_API unsigned cm_f_abi() { return 1; }
static bool add(U a,U b,U& out) { if (b>std::numeric_limits<U>::max()-a) return false; out=a+b; return true; }
static bool mul(U a,U b,U& out) { if (a && b>std::numeric_limits<U>::max()/a) return false; out=a*b; return true; }
F_API int cm_f_fixed(U size,U row,U word,int reverse,U p,U l,U w,U* a,U* b) {
 if (!a||!b||!row||!word||row%word||size%word) return FUNCTION_INVALID;
 if (!reverse) {
  if (p>=size) return ADDRESS_OUT_OF_RANGE;
  if (p%word) return ADDRESS_NOT_ALIGNED;
  *a=p/row+1; *b=(p%row)/word+1; return OK;
 }
 if (!l||!w||w>row/word) return COORDINATE_OUT_OF_RANGE;
 U x,y,z;
 if (!mul(l-1,row,x)||!mul(w-1,word,y)||!add(x,y,z)||z>=size) return COORDINATE_OUT_OF_RANGE;
 *a=z; *b=0; return OK;
}
static bool decode(const std::uint8_t* s,U n,U i,int enc,U& width,std::uint32_t& cp) {
 if(i>=n) return false;
 if(enc==1) {
  auto b=s[i]; if(b<0x80){width=1;cp=b;return true;}
  if(b>=0xC2&&b<=0xDF){width=2;cp=b&31;}
  else if(b>=0xE0&&b<=0xEF){width=3;cp=b&15;}
  else if(b>=0xF0&&b<=0xF4){width=4;cp=b&7;} else return false;
  if(width>n-i)return false;
  for(U j=1;j<width;++j){auto c=s[i+j];if((c&0xC0)!=0x80)return false;cp=(cp<<6)|(c&63);}
  if((width==2&&cp<0x80)||(width==3&&cp<0x800)||(width==4&&cp<0x10000)||cp>0x10FFFF||(cp>=0xD800&&cp<=0xDFFF))return false;
  return true;
 }
 if(enc!=2&&enc!=3)return false;
 if(n-i<2)return false;
 auto unit=[&](U j)->std::uint32_t{return enc==2?std::uint32_t(s[j])|(std::uint32_t(s[j+1])<<8):(std::uint32_t(s[j])<<8)|s[j+1];};
 cp=unit(i);width=2;
 if(cp>=0xDC00&&cp<=0xDFFF)return false;
 if(cp>=0xD800&&cp<=0xDBFF){if(n-i<4)return false;auto lo=unit(i+2);if(lo<0xDC00||lo>0xDFFF)return false;cp=0x10000+((cp-0xD800)<<10)+(lo-0xDC00);width=4;}
 return true;
}
// Encodings: UTF-8=1, UTF-16LE=2, UTF-16BE=3; explicit endian, BOM is a code point.
// Newline bytes do not represent coordinates; CRLF is a single break.
// Validates the complete bounded snapshot even when the requested coordinate is found early.
F_API int cm_f_text(const std::uint8_t* s,U n,int enc,int reverse,U p,U l,U w,U* a,U* b) {
 if(!a||!b||(!s&&n)||enc<1||enc>3)return FUNCTION_INVALID;
 if(n>MAX_TEXT)return RESOURCE_LIMIT;
 if(!reverse&&p>=n)return ADDRESS_OUT_OF_RANGE;
 if(reverse&&(!l||!w))return COORDINATE_OUT_OF_RANGE;
 U line=1,col=1,ans1=0,ans2=0;bool found=false,prev_cr=false;
 for(U i=0;i<n;){
  U width;std::uint32_t cp;if(!decode(s,n,i,enc,width,cp))return DECODE_ERROR;
  if(cp==13){++line;col=1;prev_cr=true;}
  else if(cp==10){if(!prev_cr)++line;col=1;prev_cr=false;}
  else {prev_cr=false;if((!reverse&&p==i)||(reverse&&l==line&&w==col)){found=true;ans1=reverse?i:line;ans2=reverse?0:col;}++col;}
  i+=width;
 }
 if(!found)return reverse?COORDINATE_OUT_OF_RANGE:ADDRESS_NOT_ALIGNED;
 *a=ans1;*b=ans2;return OK;
}
