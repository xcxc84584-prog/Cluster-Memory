/** Generated page contract cost, not a DOM, storage or TB throughput benchmark. */
import {validatePage,heatLevel} from "../plugins/UI/dist/list-model.js";
for(const n of [1000,10000,100000,1000000]){
 const t=performance.now(),bins=Array(6).fill(0);
 for(let first=0;first<n;first+=25){
  const items=Array.from({length:25},(_,j)=>({id:String(first+j),name:"Topic",type:"tag",version:1,agent_id:"agent",
    created_at:"2026-01-01T00:00:00Z",retrieval_count:(first+j)%250,source_count:0}));
  const page=validatePage({items,kind:"tag",schema:"ui-list-page/1",snapshot_id:"s",total:n,matched:n,total_retrieval_count:String(n*124.5),
    next_cursor:first+25<n?String(first+25):null},"tag",{snapshot_id:"s",cursor:String(first)});
  for(const item of page.items)bins[heatLevel(item.count)]++;
 }
 console.log(JSON.stringify({n,ms:Math.round(performance.now()-t),bins,rss:process.memoryUsage().rss}));
}
