// C private ABI 1. Metadata only. No source I/O, no permits, no persistence.
#include <algorithm>
#include <cstdint>
#include <vector>
#include <new>
#include <utility>
#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C" __attribute__((visibility("default")))
#endif
using U=uint64_t;
constexpr U MAX_SIZE=U(1)<<40, MAX_EXTENTS=65536;
enum Status { OK=0, BAD=1, BOUNDS=2, LIMIT=3, DELETED=4, UNKNOWN=5, SMALL=6, INTERNAL=7 };
struct Extent { U origin,offset,length; };
struct Range { U begin,end; };
struct Piece { U origin,begin,end,pos; };
static bool valid(U n,U p,U d){return n<=MAX_SIZE&&p<=n&&d<=n-p;}
static int geometry(U n,U p,U d,U a,U* result){
    if(!result)return BAD;
    if(!valid(n,p,d))return BOUNDS;
    if(a>MAX_SIZE-(n-d))return LIMIT;
    *result=n-d+a;return OK;
}
EXPORT uint32_t cm_c_abi(){return 1;}
EXPORT int cm_c_geometry(U n,U p,U d,U a,U* result){
    return geometry(n,p,d,a,result);
}
EXPORT int cm_c_map_point(U n,U p,U d,U a,U x,U* result){
    U size=0;int rc=geometry(n,p,d,a,&size);
    if(rc)return rc;
    if(!result)return BAD;
    if(x>=n)return BOUNDS;
    if(x>=p&&x-p<d)return DELETED;
    *result=x<p?x:x-d+a;return OK;
}
static int pieces(const Extent* in,U count,std::vector<Piece>& out,U& size){
    if(count>MAX_EXTENTS)return LIMIT;
    if(count&&!in)return BAD;
    size=0;out.reserve(static_cast<size_t>(count));
    for(U i=0;i<count;++i){
        const auto& e=in[i];
        if(!e.origin||!e.length||e.offset>MAX_SIZE||e.length>MAX_SIZE-e.offset)return BAD;
        if(e.length>MAX_SIZE-size)return LIMIT;
        out.push_back({e.origin,e.offset,e.offset+e.length,size});size+=e.length;
    }
    auto sorted=out;
    std::sort(sorted.begin(),sorted.end(),[](const Piece&a,const Piece&b){return std::pair(a.origin,a.begin)<std::pair(b.origin,b.begin);});
    for(size_t i=1;i<sorted.size();++i)
        if(sorted[i].origin==sorted[i-1].origin&&sorted[i].begin<sorted[i-1].end)return BAD;
    return OK;
}
static void append(std::vector<Range>& r,U a,U b){
    if(a==b)return;
    if(!r.empty()&&r.back().end==a)r.back().end=b;
    else r.push_back({a,b});
}
// Trusted caller must prove both complete roots. 'complete' is a fixture assertion,
// never proof of authenticity. Coordinates have already been resolved by F.
EXPORT int cm_c_project(uint32_t code,uint32_t complete,const Extent* old,U old_count,
    const Extent* now,U now_count,U start,U end,Range* result,U cap,U* count,U* survived){
    if(!count||!survived||code>3||complete>1||cap>MAX_EXTENTS||(!result&&cap))return BAD;
    *count=0;*survived=0;
    try{
        std::vector<Piece> current,anchor;
        U n=0,m=0;int rc=pieces(now,now_count,current,n);if(rc)return rc;
        if(start>end)return BOUNDS;
        std::vector<Range> ranges;
        if(code<2){
            if(end>n)return BOUNDS;
            if(start!=end)ranges.push_back({start,end});
            *survived=end-start;
        }else{
            if(!complete)return UNKNOWN;
            rc=pieces(old,old_count,anchor,m);if(rc)return rc;
            if(end>m)return BOUNDS;
            if(start==end)return UNKNOWN; // historical gap affinity not yet implemented
            std::vector<Piece> selected;
            for(auto e:anchor){
                U len=e.end-e.begin, a=std::max(start,e.pos),b=std::min(end,e.pos+len);
                if(a<b)selected.push_back({e.origin,e.begin+a-e.pos,e.begin+b-e.pos,0});
            }
            auto cmp=[](const Piece&a,const Piece&b){return std::pair(a.origin,a.begin)<std::pair(b.origin,b.begin);};
            std::sort(selected.begin(),selected.end(),cmp);
            auto by_origin=current;std::sort(by_origin.begin(),by_origin.end(),cmp);
            std::vector<Range> hits;size_t i=0,j=0;
            while(i<selected.size()&&j<by_origin.size()){
                auto a=selected[i],b=by_origin[j];
                if(a.origin<b.origin){++i;continue;}
                if(a.origin>b.origin){++j;continue;}
                U lo=std::max(a.begin,b.begin),hi=std::min(a.end,b.end);
                if(lo<hi){
                    if(hits.size()>=MAX_EXTENTS)return LIMIT;
                    hits.push_back({b.pos+lo-b.begin,b.pos+hi-b.begin});*survived+=hi-lo;
                }
                if(a.end<=b.end)++i;
                if(b.end<=a.end)++j;
            }
            if(hits.empty())return DELETED;
            std::sort(hits.begin(),hits.end(),[](const Range&a,const Range&b){return a.begin<b.begin;});
            if(code==2)ranges.push_back({hits.front().begin,hits.back().end});
            else for(auto x:hits)append(ranges,x.begin,x.end);
        }
        *count=ranges.size();
        if(ranges.size()>cap)return SMALL;
        for(size_t k=0;k<ranges.size();++k)result[k]=ranges[k];
        return OK;
    }catch(const std::bad_alloc&){return LIMIT;}catch(...){return INTERNAL;}
}
