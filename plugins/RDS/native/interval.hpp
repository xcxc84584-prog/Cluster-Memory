#pragma once
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>
namespace cluster::rds {
struct Span { std::uint64_t start,end; bool operator==(const Span&) const = default; };
inline std::vector<Span> merge(std::vector<Span> v) {
    for(auto s:v) if(s.start>=s.end) throw std::invalid_argument("invalid span");
    std::sort(v.begin(),v.end(),[](auto a,auto b){return a.start<b.start || (a.start==b.start && a.end<b.end);});
    std::vector<Span> o;
    for(auto s:v) {
        if(!o.empty() && s.start<=o.back().end) o.back().end=std::max(o.back().end,s.end);
        else o.push_back(s);
    }
    return o;
}
inline std::vector<Span> difference(std::vector<Span> q,std::vector<Span> h) {
    q=merge(std::move(q));h=merge(std::move(h));
    std::vector<Span> o;std::size_t j=0;
    for(auto [a,b]:q) {
        while(j<h.size()&&h[j].end<=a) ++j;
        auto k=j;auto cursor=a;
        while(k<h.size()&&h[k].start<b) {
            if(h[k].start>cursor) o.push_back({cursor,std::min(h[k].start,b)});
            cursor=std::max(cursor,h[k].end);
            if(cursor>=b) break;
            ++k;
        }
        if(cursor<b) o.push_back({cursor,b});
        j=k;
    }
    return o;
}
}
